package remotestore

import (
	"encoding/json"
	"time"
)

const (
	DefaultMaxPendingRecords = 50_000
	DefaultMaxPendingBytes   = 16 << 20
	DefaultMaxPendingAge     = 3 * time.Hour
)

// ErrQueueFull means no record was accepted and the scanner state did not
// change. Existing records, including an in-flight POST, keep their place.
var ErrQueueFull = errRemoteStore("report queue is full")

// queued travels with the record through retries. Neither field is on the
// wire. Use a monotonic local clock for age, independently of observed_at.
type queued struct {
	at    time.Time
	bytes int
}

func (q queued) queueInfo() queued { return q }

type queueItem interface{ queueInfo() queued }

// admitLocked reserves capacity for one record. Callers append the record
// under the same lock without any further fallible operation. Count encoded
// JSON (including escaped strings), excluding the fixed request envelope.
func (s *Store) admitLocked(record any, now time.Time) (queued, error) {
	if s.flushing == 0 {
		s.expireLocked(now, s.pendingCountsLocked())
	}
	if s.pendingCountsLocked().total() >= s.cfg.MaxPendingRecords {
		s.rejected++
		return queued{}, ErrQueueFull
	}
	b, err := json.Marshal(record)
	if err != nil {
		return queued{}, errRemoteStore("encode queued record: %w", err)
	}
	if len(b) > s.cfg.MaxPendingBytes-s.pendingBytes {
		s.rejected++
		return queued{}, ErrQueueFull
	}
	s.pendingBytes += len(b)
	return queued{at: now, bytes: len(b)}, nil
}

func expiredPrefix[T queueItem](items []T, n int, cutoff time.Time) int {
	i := 0
	for i < n && !items[i].queueInfo().at.After(cutoff) {
		i++
	}
	return i
}

// expireLocked only runs between requests. Never change an in-flight prefix.
// Limit eviction during a drain to the snapshot the flusher owns.
func (s *Store) expireLocked(now time.Time, remaining batchCounts) batchCounts {
	cutoff := now.Add(-s.cfg.MaxPendingAge)
	drop := batchCounts{
		confirmed:  expiredPrefix(s.pendingConfirmed, remaining.confirmed, cutoff),
		discovered: expiredPrefix(s.pendingDiscovered, remaining.discovered, cutoff),
		health:     expiredPrefix(s.pendingHealth, remaining.health, cutoff),
		edges:      expiredPrefix(s.pendingEdges, remaining.edges, cutoff),
	}
	if n := drop.total(); n > 0 {
		s.expired += uint64(n)
		s.discardLocked(drop)
		s.retry = s.retry.minus(drop)
		remaining = remaining.minus(drop)
	}
	return remaining
}

func (b batchCounts) minus(n batchCounts) batchCounts {
	return batchCounts{
		confirmed:  max(0, b.confirmed-n.confirmed),
		discovered: max(0, b.discovered-n.discovered),
		health:     max(0, b.health-n.health),
		edges:      max(0, b.edges-n.edges),
	}
}

func discardPrefix[T queueItem](items []T, count int, pendingBytes *int) []T {
	for _, item := range items[:count] {
		*pendingBytes -= item.queueInfo().bytes
	}
	if len(items) == count {
		return nil
	}
	clear(items[:count])
	return items[count:]
}

func (s *Store) discardLocked(batch batchCounts) {
	s.pendingConfirmed = discardPrefix(s.pendingConfirmed, batch.confirmed, &s.pendingBytes)
	s.pendingDiscovered = discardPrefix(s.pendingDiscovered, batch.discovered, &s.pendingBytes)
	s.pendingHealth = discardPrefix(s.pendingHealth, batch.health, &s.pendingBytes)
	s.pendingEdges = discardPrefix(s.pendingEdges, batch.edges, &s.pendingBytes)
}

func olderHead[T queueItem](oldest time.Time, items []T) time.Time {
	if len(items) > 0 {
		if t := items[0].queueInfo().at; oldest.IsZero() || t.Before(oldest) {
			return t
		}
	}
	return oldest
}

func (s *Store) oldestLocked() time.Time {
	var t time.Time
	t = olderHead(t, s.pendingConfirmed)
	t = olderHead(t, s.pendingDiscovered)
	t = olderHead(t, s.pendingHealth)
	return olderHead(t, s.pendingEdges)
}

// DeliveryStats is a point-in-time view. Pending includes InFlight. Rejected
// counts capacity refusals. CentralRejected counts permanent rejections
// acknowledged by the API. Expired and Abandoned count accepted records
// discarded by age or during shutdown. A lost acknowledgement cannot tell
// the satellite whether central storage had already committed a record.
type DeliveryStats struct {
	Pending, PendingBytes, InFlight int
	OldestAge                       time.Duration
	LastSuccess, LastSeedRefresh    time.Time
	Rejected, Expired, Abandoned    uint64
	CentralRejected                 uint64
}

func (s *Store) DeliveryStats() DeliveryStats {
	s.mu.Lock()
	defer s.mu.Unlock()

	var age time.Duration
	if oldest := s.oldestLocked(); !oldest.IsZero() {
		age = time.Since(oldest)
	}
	return DeliveryStats{
		Pending: s.pendingCountsLocked().total(), PendingBytes: s.pendingBytes, InFlight: s.inFlight,
		OldestAge: age, LastSuccess: s.lastFlushSuccess, LastSeedRefresh: s.seeds.refreshed,
		Rejected: s.rejected, Expired: s.expired, Abandoned: s.abandoned,
		CentralRejected: s.centralRejected,
	}
}
