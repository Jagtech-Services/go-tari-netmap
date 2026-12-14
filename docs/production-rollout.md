# Upgrade and rollback

Upgrade the central API before the satellites. Keep a known-good binary and
configuration for each network. The changes are additive. Older code can read
the upgraded database, but it has the original delivery and approval behavior.

## Prepare the database

1. Verify a restorable backup, free space and the target database and schema.
   Rehearse against a copy. Migrations hold a session advisory lock, so use a
   direct or session-pinned connection. Keep older migrators out of the startup
   window. They do not participate in this lock.
2. Check whether `node_health` is already a hypertable. Startup now applies
   the compatible key before conversion. An existing plain table with pending
   conversion and a working TimescaleDB installation may move existing data.
   Size that operation and schedule a maintenance window before restarting.
3. For a busy installation with the existing `nodes` and `node_addresses`
   tables, prebuild the three indexes for migration 0019 with the service's
   database and search path. Run each statement outside a transaction.

   ```sh
   psql -X -v ON_ERROR_STOP=1 -f scripts/prebuild_address_indexes.sql
   ```

   These concurrent builds consume disk and I/O. Without prebuilding, migration
   0019 builds the indexes transactionally and writers can wait for completion.
   If a concurrent build fails, inspect `pg_index.indisvalid`, `indisready` and
   `pg_get_indexdef` before retrying. Startup checks the expected indexes before
   recording 0019. A conflicting name needs operator review.
4. Migration 0017 adds event receipts and 0018 adds a nullable wallet host.
   No historical decision or measurement is inferred. Keep these objects
   through rollback. The normal startup path owns migration markers.
5. On TimescaleDB, check the actual policy and recent job results. Use the
   central `-require-timescale-retention` flag when that policy is required.
   The startup check verifies scheduling. Inspect recent executions separately.
   On plain PostgreSQL, arrange independent health-history retention.

```sql
SELECT h.hypertable_schema, h.hypertable_name, j.job_id, j.scheduled,
       j.config->>'drop_after' AS drop_after, s.last_run_status,
       s.last_successful_finish, s.total_failures, s.next_start
FROM timescaledb_information.hypertables h
LEFT JOIN timescaledb_information.jobs j
  ON (j.hypertable_schema, j.hypertable_name) = (h.hypertable_schema, h.hypertable_name)
 AND j.proc_name = 'policy_retention'
LEFT JOIN timescaledb_information.job_stats s ON s.job_id = j.job_id
WHERE format('%I.%I', h.hypertable_schema, h.hypertable_name)::regclass = 'node_health'::regclass;
```

Expect one scheduled 30-day policy. Check the next run and recent successes,
including after restore. A new job may have no execution history yet.

## Roll out one network at a time

1. Verify `-network`, the optional wire byte, the wallet flag and any owned
   mappings against the [configuration table](../README.md#configuration).
   Explicit mappings restrict gRPC polling. With no map, direct gRPC attempts
   against P2P addresses remain enabled. A successful probe indicates reachability.
2. Quiesce all older central writers for this network and verify their
   in-flight work has drained. This includes report receivers, API and admin
   handlers, background collectors and other writer jobs. Stopping and joining
   the entire older central process fleet is the simplest fence. Removing a
   process from HTTP routing leaves its background collector running. Start
   the new central instances after this fence and route writes only to them.
   Recheck a submission on HTTP 409. A successful wallet approval persists the
   probed host and port. Existing port-only rows retain their primary host.
   Operator-configured targets still apply when enabled.
3. Check central errors, process memory, database pool waits and owner poll
   progress. Directory responses keep the existing filters and JSON contract.
   Each page has a coherent count and ordering by address then ID. Separate
   offsets can observe different snapshots during writes. A client that reads
   one offset page from the older version and another from the new version can
   miss nodes sharing an address. Pin the whole walk to one version, or restart
   at offset zero and deduplicate IDs after cutover. Honor `Retry-After` on a
   503. By default the directory retains pages for 60 seconds with limits
   of 256 entries and 8 MiB of keys and response buffers. There are four active
   builds and room for 64 other distinct keys. A nonpositive directory TTL
   disables retention. These limits exclude request and database overhead.
4. Upgrade one satellite after its existing backlog drains. Compare successful
   flush age, applied counts, duplicates, rejected records, central receipts,
   and seed freshness before expanding. Stop expansion on unexplained losses,
   sustained queue growth, stale seeds, or repeated identity conflicts.

## Delivery and shutdown

New senders preserve event IDs and observation times across retries. Receipt
keys include collector and measurement kind. Cleanup retains receipts for at
least 31 days from receipt. Legacy reports use receipt time and need identical
request bytes and item positions for replay detection. An old receiver can
still collapse multiple checks for one target. Keep clocks synchronized.

An HTTP 200 can contain per-kind rejection counts. An ownership conflict or
unconfirmed address/key pair is skipped and counted so independent records
can drain. Review the conflicting registrations and logs. Transient write
errors keep the batch queued. See the [report contract](../internal/docs/openapi.yaml).

The satellite queue is in memory. It flushes at 500 records or every minute
by default. New records are refused at 50,000 pending records or 16 MiB of
encoded records, including work in flight. Queued records expire after three
hours. A restart can lose all outstanding records and the satellite's recent
poll history. Central scheduling recovers recent results from PostgreSQL.

Monitor these suffixes under `netmap_<network>_p2p_responder_`.

| Metric | Interpretation |
| --- | --- |
| `report_pending_records`, `report_pending_bytes`, `report_in_flight_records` | In-flight work is already included in pending totals. |
| `report_oldest_pending_age_seconds`, `report_last_successful_flush_timestamp_seconds` | A zero timestamp means no successful POST yet. Persistent heartbeat failures or overdue records fail readiness after five minutes by default. |
| `report_rejected_records_total`, `report_discarded_records_total` | Capacity refusals and accepted records lost on expiry or shutdown. Check final process logs as a last scrape can miss shutdown losses. |
| `report_central_rejected_records_total` | Permanent rejections in acknowledged reports. |
| `seed_last_successful_refresh_timestamp_seconds` | A valid refresh replaces eligibility, including an empty result. An unavailable feed expires after five refresh intervals, normally five minutes. |

Each P2P shard has twelve shared poll and discovery slots including one
reserved for owners and one for first contact. The public HTTP drain allows
ten seconds and metrics allow five. Established outbound probes in the
pinned P2P library may wait up to 180 seconds. The satellite attempts a final
five-second flush after workers exit. Allow supervisor grace for the whole
sequence, including callbacks, and verify it against your workload.

## Recover by rolling forward

After the new receiver has accepted reports or approved aliases, a writable
binary-only rollback to `main` is unsafe. The older merge can discard approved
owner and wallet metadata and one of two distinct edge observations while
leaving both new receipts intact. Replaying the original report then counts
both events as duplicates without restoring the deleted observation. Older
wallet writes can also change the approved port while leaving the new host
unchanged. Keep the older central binary out of the upgraded write path.

If a release problem appears, preserve the database, receipts, migration
ledger and logs. Fence the affected central write path while preparing a
corrected forward version. Keep satellites running during a short central
interruption when their in-memory backlog has headroom, and watch flush age,
rejections and discarded records. A restart can lose their queued records.
Reconcile any already misattributed or discarded observations from independent
evidence before resuming the affected path. Test this recovery procedure on a
restored copy before deployment.
