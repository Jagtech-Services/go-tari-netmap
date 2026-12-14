-- The ordering timestamp of a health check is a Timescale partition key.
-- A separate, ordinary table lets us claim an event independently of both
-- that timestamp and the identity to which its address currently resolves.
-- No rewrite, index rebuild or backfill of existing observations is needed.
CREATE TABLE IF NOT EXISTS collector_event_receipts (
    collector text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('health', 'edge')),
    event_id uuid NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    observation_id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (collector, kind, event_id)
);

CREATE INDEX IF NOT EXISTS collector_event_receipts_received_at_idx
    ON collector_event_receipts (received_at);
