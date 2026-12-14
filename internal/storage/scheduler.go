package storage

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// LocalPollHistory supplies just the newest three local outcomes per node.
// A satellite's observations cannot advance this collector's clock. The
// lateral LIMIT uses the existing (node_id, ts DESC) index, avoiding a full
// ranking of the health table or one round trip per node at startup.
func (s *pgStore) LocalPollHistory(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]HealthCheck, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT n.node_id, h.ts, h.reachable
		FROM unnest($1::uuid[]) AS n(node_id)
		CROSS JOIN LATERAL (
			SELECT ts, reachable FROM node_health
			WHERE node_id = n.node_id AND reported_by_collector IS NULL
			ORDER BY ts DESC LIMIT 3
		) h
		ORDER BY n.node_id, h.ts DESC
	`, ids)
	if err != nil {
		return nil, fmt.Errorf("storage: read local poll history: %w", err)
	}
	defer rows.Close()
	out := make(map[uuid.UUID][]HealthCheck, len(ids))
	for rows.Next() {
		var h HealthCheck
		if err := rows.Scan(&h.NodeID, &h.Timestamp, &h.Reachable); err != nil {
			return nil, fmt.Errorf("storage: scan local poll history: %w", err)
		}
		out[h.NodeID] = append(out[h.NodeID], h)
	}
	return out, rows.Err()
}
