package storage

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// GetNodes is the batch form of GetNode. A missing ID returns ErrNotFound,
// including when the corresponding identity was merged between reads.
func (s *pgStore) GetNodes(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]Node, error) {
	out := make(map[uuid.UUID]Node, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = ANY($1)", ids)
	if err != nil {
		return nil, fmt.Errorf("storage: get nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan node: %w", err)
		}
		out[n.ID] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: get nodes: %w", err)
	}
	for _, id := range ids {
		if _, ok := out[id]; !ok {
			return nil, ErrNotFound
		}
	}
	return out, nil
}

// ListAttributedNodes returns the owner-tagged map population, including
// P2P-discovered nodes. The directory and map share the same tag predicate.
func (s *pgStore) ListAttributedNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE "+nodeHasOwnerPredicate+" ORDER BY address, id")
	if err != nil {
		return nil, fmt.Errorf("storage: list attributed nodes: %w", err)
	}
	defer rows.Close()
	var nodes []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan attributed node: %w", err)
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list attributed nodes: %w", err)
	}
	return nodes, nil
}

// VisitNodeCapabilities streams just the inputs needed for the dashboard
// and stats summaries. Match the public view's primary-address fallback:
// only use it when the node has no node_addresses rows. Leave classification
// to the caller so malformed, onion and IP hosts have the same semantics
// as the public node response.
func (s *pgStore) VisitNodeCapabilities(ctx context.Context, visit func(source DiscoverySource, confirmed bool, addresses []string)) error {
	rows, err := s.pool.Query(ctx, `
		SELECT n.discovery_source, COALESCE(octet_length(n.public_key) > 0, false),
		       array_agg(COALESCE(a.address, n.address))
		FROM nodes n LEFT JOIN node_addresses a ON a.node_id = n.id
		GROUP BY n.id`)
	if err != nil {
		return fmt.Errorf("storage: query node capabilities: %w", err)
	}
	defer rows.Close()
	var source string
	var confirmed bool
	var addresses []string
	for rows.Next() {
		if err := rows.Scan(&source, &confirmed, &addresses); err != nil {
			return fmt.Errorf("storage: scan node capabilities: %w", err)
		}
		visit(DiscoverySource(source), confirmed, addresses)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("storage: query node capabilities: %w", err)
	}
	return nil
}

// CollectorCounts holds the queue and discovery-source gauges for one
// snapshot of the node and probe populations.
type CollectorCounts struct {
	P2P, Registry, Both                      int
	ConfirmedOwned, ConfirmedGeneric         int
	UnconfirmedActive, UnconfirmedLikelyDead int
	NeverContacted                           int
}

// CollectorCounts aggregates a single consistent snapshot for Prometheus.
// Confirmed queues use the same ownership predicate as NodeFilter.Owned.
// For unconfirmed nodes the (node_id, ts DESC) index supplies at most the
// latest three probes, across all transports. As in IsLikelyDead, three
// failures are required, and any success in that window keeps a node active.
func (s *pgStore) CollectorCounts(ctx context.Context) (CollectorCounts, error) {
	const query = `
		SELECT count(*) FILTER (WHERE discovery_source = $1),
		       count(*) FILTER (WHERE discovery_source = $2),
		       count(*) FILTER (WHERE discovery_source = $3),
		       count(*) FILTER (WHERE public_key IS NOT NULL),
		       count(*) FILTER (WHERE public_key IS NOT NULL AND ` + nodeOwnedPredicate + `),
		       count(*) FILTER (WHERE public_key IS NULL AND recent.probes = 0),
		       count(*) FILTER (WHERE recent.probes > 0 AND (recent.probes < 3 OR recent.success)),
		       count(*) FILTER (WHERE recent.probes = 3 AND NOT recent.success)
		FROM nodes n
		CROSS JOIN LATERAL (
			SELECT count(*) AS probes, bool_or(reachable) AS success
			FROM (
				SELECT reachable FROM node_health
				WHERE n.public_key IS NULL AND node_id = n.id
				ORDER BY ts DESC LIMIT 3
			) latest
		) recent`
	var counts CollectorCounts
	var confirmed int
	if err := s.pool.QueryRow(ctx, query, DiscoverySourceP2P, DiscoverySourceRegistry, DiscoverySourceBoth).Scan(
		&counts.P2P, &counts.Registry, &counts.Both, &confirmed, &counts.ConfirmedOwned,
		&counts.NeverContacted, &counts.UnconfirmedActive, &counts.UnconfirmedLikelyDead,
	); err != nil {
		return CollectorCounts{}, fmt.Errorf("storage: collector counts: %w", err)
	}
	counts.ConfirmedGeneric = confirmed - counts.ConfirmedOwned
	return counts, nil
}
