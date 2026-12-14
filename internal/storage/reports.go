package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// ReportEvent carries the stable satellite identity of one observation.
// BatchID is a compatibility key for pre-receipt installations. ObservedAt
// is nil for old senders, for which the only known time is receipt time.
type ReportEvent struct {
	Collector  string
	ID         uuid.UUID
	BatchID    uuid.UUID
	ObservedAt *time.Time
}

// In each statement the observation and its receipt commit together. An
// insertion failure rolls back the receipt. Concurrent retries wait on the
// receipt's unique index and only the winner is allowed to insert a sample.
// PostgreSQL LEAST ignores a missing timestamp and clamps clock skew to
// receipt time so a future sample cannot outrank later local probes.
// The legacy lookup also covers a lost acknowledgement just before upgrade.
const claimReportEvent = `
 WITH claimed AS (
    INSERT INTO collector_event_receipts (collector, kind, event_id)
    VALUES (COALESCE($1::text, ''), $2, $3)
    ON CONFLICT DO NOTHING
    RETURNING observation_id, received_at
 )`

const healthColumns = `node_id, ts, reachable, probe_source, height, chain_tip_height, version,
 latency_ms, rxt_hashrate, c29_hashrate, sha3x_hashrate, peer_identity_updated_at,
 reported_by_collector, report_batch_id`

func (s *pgStore) RecordReportedHealth(ctx context.Context, event ReportEvent, in HealthCheckInput) (bool, error) {
	if in.ProbeSource == "" {
		return false, fmt.Errorf("storage: probe_source is required")
	}
	var collector *string
	if event.Collector != "" {
		collector = &event.Collector
	}
	tag, err := s.pool.Exec(ctx, claimReportEvent+`
   INSERT INTO node_health (id, `+healthColumns+`)
   SELECT observation_id, $4, LEAST($5::timestamptz, received_at), $6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$1,$16
   FROM claimed
   WHERE NOT EXISTS (
     SELECT FROM node_health
     WHERE node_id=$4 AND report_batch_id=$16 AND reported_by_collector IS NOT DISTINCT FROM $1
   )`, collector, "health", event.ID, in.NodeID, event.ObservedAt, in.Reachable, string(in.ProbeSource),
		in.Height, in.ChainTipHeight, in.Version, in.LatencyMS, in.RxtHashrate, in.C29Hashrate, in.Sha3xHashrate, in.PeerIdentityUpdatedAt, event.BatchID)
	if err != nil {
		return false, fmt.Errorf("storage: record reported health: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (s *pgStore) RecordReportedEdge(ctx context.Context, event ReportEvent, from, to uuid.UUID) (bool, error) {
	// Keep the legacy key whenever possible, so a rolled-back receiver
	// also recognizes a retry. The old unique index has no collector
	// column. Only collisions with another collector need a scoped key.
	scoped := uuid.NewSHA1(event.BatchID, []byte(event.Collector))
	var inserted bool
	err := s.pool.QueryRow(ctx, claimReportEvent+`
    , first_write AS (
        INSERT INTO peer_edge_observations (id, from_node_id, to_node_id, observed_at, reported_by_collector, report_batch_id)
        SELECT observation_id, $4, $5, LEAST($6::timestamptz,received_at), $1, $7 FROM claimed
        ON CONFLICT (from_node_id,to_node_id,report_batch_id) WHERE report_batch_id IS NOT NULL DO NOTHING
        RETURNING id
    ), scoped_write AS (
        INSERT INTO peer_edge_observations (id, from_node_id, to_node_id, observed_at, reported_by_collector, report_batch_id)
        SELECT observation_id, $4, $5, LEAST($6::timestamptz,received_at), $1, $8 FROM claimed
        WHERE NOT EXISTS (SELECT FROM first_write) AND NOT EXISTS (
          SELECT FROM peer_edge_observations
          WHERE from_node_id=$4 AND to_node_id=$5 AND report_batch_id=$7 AND reported_by_collector=$1
        )
        ON CONFLICT (from_node_id,to_node_id,report_batch_id) WHERE report_batch_id IS NOT NULL DO NOTHING
        RETURNING id
    )
    SELECT EXISTS (SELECT FROM first_write) OR EXISTS (SELECT FROM scoped_write)`,
		event.Collector, "edge", event.ID, from, to, event.ObservedAt, event.BatchID, scoped).Scan(&inserted)
	if err != nil {
		return false, fmt.Errorf("storage: record reported edge: %w", err)
	}
	return inserted, nil
}

// Keep receipts beyond both 30-day data windows, measured from central
// receipt rather than the (possibly older) time of observation.
const ReportReceiptRetention = 31 * 24 * time.Hour

func (s *pgStore) PruneReportReceipts(ctx context.Context, before time.Time, batchSize int) (int64, error) {
	if batchSize <= 0 {
		return 0, fmt.Errorf("storage: positive receipt prune batch size required")
	}
	var count int64
	for {
		tag, err := s.pool.Exec(ctx, `DELETE FROM collector_event_receipts WHERE ctid IN (
     SELECT ctid FROM collector_event_receipts WHERE received_at < $1 ORDER BY received_at LIMIT $2
   )`, before, batchSize)
		if err != nil {
			return count, fmt.Errorf("storage: prune collector receipts: %w", err)
		}
		count += tag.RowsAffected()
		if tag.RowsAffected() < int64(batchSize) {
			return count, nil
		}
	}
}
