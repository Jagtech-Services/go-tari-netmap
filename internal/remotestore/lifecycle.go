package remotestore

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// Run refreshes the publication snapshot independently of report delivery.
// Both workers stop on ctx cancellation. Close owns the final flush.
func (s *Store) Run(ctx context.Context) error {
	s.mu.Lock()
	s.startedAt = time.Now()
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(s.cacheRefreshInterval())
		defer ticker.Stop()
		for ctx.Err() == nil {
			if err := s.refreshCache(ctx); err != nil && ctx.Err() == nil {
				s.logf("remotestore: seed_list refresh failed: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() { <-done }()

	// A burst of writes must not bypass retry backoff. Disable the size
	// trigger until the retry timer fires. Jitter keeps satellites from
	// retrying in lockstep after a shared outage.
	interval := s.flushInterval()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	trigger := s.flushTrigger
	var backoff time.Duration
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		case <-trigger:
			if s.PendingRecordCount() < s.flushBatchSize() {
				continue // a prior flush already drained this signal
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if err := s.flushOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			backoff = min(max(time.Second, backoff*2), time.Minute, interval)
			wait := backoff - rand.N(backoff/2+1)
			s.logf("remotestore: flush failed, retrying in %s: %v", wait, err)
			trigger = nil
			timer.Reset(wait)
			continue
		}
		backoff = 0
		trigger = s.flushTrigger
		timer.Reset(interval)
	}
}

// Ping checks the actual report channel as well as central HTTP reachability.
// A stuck first POST, heartbeat or old outstanding record can each go stale
// even without a completed failure. An idle store without heartbeats or
// pending work has no delivery deadline.
func (s *Store) Ping(ctx context.Context) error {
	s.mu.Lock()
	oldest := s.oldestLocked()
	lastSuccess, lastErr := s.lastFlushSuccess, s.lastFlushErr
	first := s.firstFlushAttempt
	heartbeats := len(s.cfg.SelfAddresses) > 0
	if heartbeats && !s.startedAt.IsZero() {
		first = s.startedAt
	}
	s.mu.Unlock()

	threshold := s.reportChannelUnhealthyThreshold()
	if !oldest.IsZero() && time.Since(oldest) >= threshold {
		return errRemoteStore("report channel unhealthy: oldest unacknowledged record is %s old (threshold %s)", time.Since(oldest).Round(time.Second), threshold)
	}
	if heartbeats || lastErr != nil {
		if lastSuccess.IsZero() && !first.IsZero() && time.Since(first) >= threshold {
			return errRemoteStore("report channel unhealthy: no flush has ever succeeded (threshold %s, last error %v)", threshold, lastErr)
		}
		if !lastSuccess.IsZero() && time.Since(lastSuccess) >= threshold {
			return errRemoteStore("report channel unhealthy: last successful flush was %s ago (threshold %s, last error %v)", time.Since(lastSuccess).Round(time.Second), threshold, lastErr)
		}
	}

	url := strings.TrimRight(s.cfg.BaseURL, "/") + "/healthz"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errRemoteStore("build healthz request: %w", err)
	}

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return errRemoteStore("ping central API: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return errRemoteStore("ping central API: unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Close stops accepting writes and gives the in-memory queue one last
// best-effort flush. Anything still unacknowledged is lost on process exit.
func (s *Store) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.flush(ctx, true); err != nil {
		s.mu.Lock()
		left := s.pendingCountsLocked()
		s.abandoned += uint64(left.total())
		s.discardLocked(left)
		s.retry = batchCounts{}
		s.mu.Unlock()
		s.logf("remotestore: final flush failed, discarded %d unacknowledged records: %v", left.total(), err)
	}
	return nil
}

// Migrate implements storage.Store as a no-op: schema migrations are the central system's
// responsibility alone (it is the only process that ever holds a direct Postgres connection --
// see this repo's governing brief), never a remote collector satellite's.
func (s *Store) Migrate(ctx context.Context) error {
	return nil
}
