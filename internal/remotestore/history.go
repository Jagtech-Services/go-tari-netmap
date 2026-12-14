package remotestore

import (
	"context"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// Keep only the scheduling inputs behind storage.IsLikelyDead. The complete
// health timeline and optional measurements belong to the central server.
type probeResult struct {
	observation
	source    storage.ProbeSource
	reachable bool
	sequence  uint64
}

const localHistoryLimit = 3

// Merge by acceptance order, including ties in the wire timestamp. A
// promotion combines the newest results from both local histories.
func (tn *trackedNode) rememberProbe(h probeResult) {
	i := 0
	for i < len(tn.history) && tn.history[i].sequence > h.sequence {
		i++
	}
	if i == localHistoryLimit {
		return
	}
	if len(tn.history) < localHistoryLimit {
		tn.history = append(tn.history, probeResult{})
	}
	copy(tn.history[i+1:], tn.history[i:])
	tn.history[i] = h
}

func (s *Store) historyLocked(id uuid.UUID, limit int, source storage.ProbeSource, successful bool) []storage.HealthCheck {
	out := []storage.HealthCheck{}
	tn := s.nodes[s.canonicalLocked(id)]
	if tn == nil {
		return out
	}
	for _, h := range tn.history {
		if (successful && !h.reachable) || (source != "" && source != h.source) {
			continue
		}
		out = append(out, storage.HealthCheck{
			ID: h.EventID, NodeID: tn.node.ID, Timestamp: h.ObservedAt,
			Reachable: h.reachable, ProbeSource: h.source,
		})
		if len(out) == limit {
			break
		}
	}
	return out
}

// GetNodeHistory returns the latest three locally accepted probe outcomes,
// newest first. Neither receipt retries nor seed refreshes add samples.
func (s *Store) GetNodeHistory(ctx context.Context, nodeID uuid.UUID, limit int) ([]storage.HealthCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.historyLocked(nodeID, limit, "", false), nil
}

func (s *Store) GetNodeHistoryForNodes(ctx context.Context, nodeIDs []uuid.UUID, limit int) (map[uuid.UUID][]storage.HealthCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[uuid.UUID][]storage.HealthCheck, len(nodeIDs))
	for _, id := range nodeIDs {
		out[id] = s.historyLocked(id, limit, "", false)
	}
	return out, nil
}

func (s *Store) GetRecentSuccessfulHealthChecks(ctx context.Context, nodeID uuid.UUID, limit int) ([]storage.HealthCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.historyLocked(nodeID, limit, "", true), nil
}

func (s *Store) GetLatestHealthCheck(ctx context.Context, nodeID uuid.UUID, probeSource storage.ProbeSource) (*storage.HealthCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.historyLocked(nodeID, 1, probeSource, false)
	if len(h) == 0 {
		return nil, nil
	}
	return &h[0], nil
}
