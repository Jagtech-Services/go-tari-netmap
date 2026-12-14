# go-tari-netmap

Tari network peer-topology + node-health mapping tool for mining-pool operators picking peers.

For an existing installation, read [Upgrade and rollback](docs/production-rollout.md)
before starting a new binary. It covers online index preparation, receiver-first
rollout, satellite loss limits, and shutdown timing.

## Architecture

- **Collector service** (`internal/collector`) discovers and probes peers over Tari P2P.
  Operators can also map owned peers to their base node gRPC endpoints.
- **Poll cadence / politeness** — discovered/generic nodes are polled at most once per hour, to
  avoid looking like abuse to the wider Tari network. Nodes explicitly tagged as pool-owned
  (`tags["pool_owned"] == true`) are polled every 5 minutes (see the constants in
  `internal/collector`).
- **Storage** (`internal/storage`) — Postgres, with an optional TimescaleDB hypertable for the
  `node_health` time-series table. Migrations live in `internal/storage/migrations` and are
  applied by a small embedded-`.sql`-file runner (`internal/storage/migrate.go`), tracked in a
  `schema_migrations` table.
  - Plain PostgreSQL is supported. Provide separate retention for `node_health`
    on that profile. TimescaleDB conversion (0002) runs after the partition-compatible
    key (0005). Optional SQL failures are logged and retried on later starts.
    Migrations require a session-pinned connection for the startup advisory lock.
    Rehearse conversion of a populated table on a copy before restarting.
  - On installations that require TimescaleDB, enable `-require-timescale-retention`
    on the central service after checking the policy. Startup then verifies the actual
    hypertable and a scheduled 30-day retention job, including after a restore.
    The flag defaults off. It leaves existing policy settings intact. Monitor the job's
    execution separately and remove the flag before rolling back to older binaries.
- **API** (`internal/api`) — an HTTP API (mounted at `/api/`) exposing node registry
  submission/listing, per-node health history, and the topology graph as JSON.
- **Web UI** (`internal/web`) — a server-rendered htmx + Go `html/template` dashboard (no
  separate JS framework, no frontend build step): a homepage with summary counts + a node
  table + a registry-submission form, and a per-node detail/history page. Public, no auth gate.

## Configuration

Both binaries require `-network`. It selects the P2P network and the existing Prometheus
metric prefix. The responder checks the first byte of incoming connections against
the same network its active scanner uses for outgoing connections.

| Flag | Tari network | P2P wire byte | Expected gRPC `GetVersion.network` | Wallet HTTP |
| --- | --- | --- | --- | --- |
| `-network mainnet` | MainNet | `0` (`0x00`) | `0` | Opt in |
| `-network testnet` | Esmeralda | `202` (`0xca`) | `38` | Disabled |

- Leave `NETMAP_NETWORK_BYTE` unset to derive it from `-network`. An explicit decimal
  byte must agree with the flag. For compatibility, testnet also accepts the previously
  documented value `38`, logs a warning and uses `202` on the wire. Use explicit `202`
  on testnet when rolling back to a binary that defaults to mainnet.
- `-wallet-http-enabled` is off by default. Only `cmd/netmap -network mainnet` accepts
  it. Without this flag, configured `NETMAP_OWNED_WALLET_HTTP_ADDRESSES` are ignored.
- `NETMAP_OWNED_GRPC_ADDRESSES` takes comma-separated `p2pAddress=grpcAddress` pairs,
  e.g. `192.0.2.7:18189=192.0.2.7:18102`. When configured, both binaries skip
  unmapped targets. An empty or unset value keeps the legacy fallback of trying
  each P2P address directly as gRPC. Verify mapped endpoints belong to the selected
  network before enabling them.
- `NETMAP_DATABASE_URL` sets the central Postgres DSN. It defaults to
  `postgres://localhost:5432/netmap`.
- `NETMAP_SEED_NODES` takes a comma-separated list of seed addresses for peer discovery.
  It defaults to an empty list.
- `-metrics-addr` (CLI flag, `cmd/netmap`) — address to serve Prometheus `/metrics` +
  `/healthz` on. Empty (the default) disables it entirely. This is a SEPARATE listener from
  `-addr` (which is normally Caddy-proxied to serve the public dashboard) — must be bound
  internal-only, never the address Caddy proxies from.

## Observability

Both binaries in this repo (`cmd/netmap` and `cmd/netmap-p2p-responder`) expose Prometheus
metrics and a `/healthz` endpoint, network-scoped via a required `-network` CLI flag
(`mainnet`/`testnet`, no default — fails fast if unset or unrecognized). This exists because the
exact same binary is deployed to both a mainnet host and a testnet host, and both get scraped
into a single shared Prometheus backend, so metric names must disambiguate which network
produced them.

Both binaries serve `/metrics` and `/healthz` on their own SEPARATE, opt-in `-metrics-addr`
listener — never on their existing app-facing listener (`-addr`), which is normally proxied
(e.g. by Caddy for `cmd/netmap`'s dashboard, or simply public-facing for
`cmd/netmap-p2p-responder`'s P2P port). `-metrics-addr` must be bound internal-only (see each
binary's own flag help text for the loud warning).

- `cmd/netmap` — metric names: `netmap_<network>_collector_*` (poll-loop health per probe
  source, poll-queue backlog, known-node counts by discovery source, DB health) and
  `netmap_<network>_api_*` (HTTP request counts/latency for the dashboard + JSON API).
- `cmd/netmap-p2p-responder` exposes `netmap_<network>_p2p_responder_*` metrics
  for the responder, report delivery, queue depth, loss and seed refreshes.

## Development

```
go build ./...
go vet ./...
go test ./...
gofmt -l .
go mod tidy
```

Use a **disposable** database in `TEST_DATABASE_URL`. Integration fixtures truncate
tables. Fresh migration tests also create and remove temporary databases and
need `CREATEDB`. A local run without a database can skip integration tests.
CI checks the inventory, runs migrations first, and requires race tests on
PostgreSQL 16 and TimescaleDB 2.22.1 with PostgreSQL 16. See
[the workflow](.github/workflows/ci.yml) for the exact commands and profiles.

See `AGENTS.md` for full conventions.

## License

MIT, see [LICENSE](LICENSE).

