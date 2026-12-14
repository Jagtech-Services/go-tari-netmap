// Package storage provides persistence for topology and node-health data.
// The backend is Postgres, with an optional TimescaleDB hypertable for the
// node_health time-series table (see internal/storage/migrations for why
// that step is best-effort rather than required).
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultDSN is used when NETMAP_DATABASE_URL is unset. It intentionally
// points at a local, non-production instance.
const DefaultDSN = "postgres://localhost:5432/netmap"

// DSNFromEnv returns the configured database DSN from NETMAP_DATABASE_URL,
// falling back to DefaultDSN if unset.
func DSNFromEnv() string {
	if dsn := os.Getenv("NETMAP_DATABASE_URL"); dsn != "" {
		return dsn
	}
	return DefaultDSN
}

// Store is the persistence interface for topology and node-health data.
type Store interface {
	// Ping checks connectivity to the underlying storage backend.
	Ping(ctx context.Context) error

	// Close releases any resources held by the Store.
	Close() error

	// Migrate applies pending schema migrations. It is safe to call
	// repeatedly (idempotent) and safe to call concurrently with normal
	// use of the Store.
	Migrate(ctx context.Context) error

	// UpsertDiscoveredNode records a node discovered by address alone (no
	// confirmed pubkey yet — e.g. a peer-walk GetPeers hop, or a registry
	// submission that hasn't been probed yet). If this address has never
	// been seen before, it creates a placeholder row (public_key NULL).
	// If it has, it bumps last_seen (and merges discovery_source into
	// DiscoverySourceBoth if it differs from the stored value, mirroring
	// the old UpsertNode's merge semantics) on the existing row for that
	// address — whether that row is still a placeholder or has since
	// been confirmed with a real pubkey. Either way, a node_addresses row
	// for address is also upserted (inserted, or its last_seen bumped).
	// tags are merged into any existing tags (like the old UpsertNode);
	// label, if non-nil, overwrites the stored label.
	UpsertDiscoveredNode(ctx context.Context, address string, discoverySource DiscoverySource, tags map[string]any, label *string) (Node, error)

	// UpsertConfirmedNode records a node we've successfully, directly
	// probed and confirmed the real pubkey of, reached at address. See
	// this method's doc comment on pgStore for the full case breakdown
	// (new node, known-pubkey/new-address, placeholder promotion, and the
	// placeholder-merge-into-already-confirmed-node case) — the short
	// version is: the same real node can be discovered at multiple
	// addresses and via multiple placeholder rows over time, and this
	// method is responsible for converging those onto a single node row
	// once its pubkey is confirmed, without losing any of the
	// health-check/peer-edge history already recorded against the
	// placeholder id(s) being retired.
	UpsertConfirmedNode(ctx context.Context, address string, publicKey []byte, discoverySource DiscoverySource) (Node, error)

	// UpsertConfirmedNodeByPubKey is UpsertConfirmedNode's address-less
	// sibling: it records/ensures a node row for a confirmed pubkey
	// WITHOUT any address at all — no node_addresses row is touched,
	// and nodes.address is left as/created as "" (empty string) rather
	// than a fabricated placeholder value. This exists for exactly one
	// case: a directly-confirmed pubkey (e.g. a real handshake) whose
	// peer claims zero advertised addresses of its own — there is
	// nothing genuinely dialable to record, but the node/pubkey
	// identity itself, and any health check against it, is still real
	// and worth persisting (see cmd/netmap-p2p-responder/responder.go's
	// onPeerIdentity). Every other caller with a real address to record
	// must use UpsertConfirmedNode instead — this method must never be
	// used to dodge recording a genuinely-known address.
	//
	// Two cases, both simpler than UpsertConfirmedNode's four (no
	// address lookup is ever performed):
	//   - pubkey not yet known: insert a brand-new node row with
	//     address = "" and no node_addresses row.
	//   - pubkey already known: leave the existing row (and its
	//     address/node_addresses, whatever they are) untouched aside
	//     from bumping last_seen and merging discoverySource, mirroring
	//     UpsertConfirmedNode case (b)'s bump semantics minus the
	//     address-touching part.
	UpsertConfirmedNodeByPubKey(ctx context.Context, publicKey []byte, discoverySource DiscoverySource) (Node, error)

	// ListNodeAddresses returns every address a node has ever been seen
	// at, oldest first.
	ListNodeAddresses(ctx context.Context, nodeID uuid.UUID) ([]NodeAddress, error)

	// ListNodeAddressesForNodes is the batch form of ListNodeAddresses:
	// it returns every address ever seen for each of nodeIDs in a single
	// query, avoiding an N+1 round trip per node. The returned map always
	// has one entry per input nodeID, even if that node has zero known
	// addresses (an empty, non-nil slice, never a missing key). An empty
	// nodeIDs returns an empty map without erroring.
	ListNodeAddressesForNodes(ctx context.Context, nodeIDs []uuid.UUID) (map[uuid.UUID][]NodeAddress, error)

	// ListNodes returns nodes matching filter. A zero-value filter returns
	// every node, unpaginated — this is the behavior internal callers
	// (e.g. the collector's Poll/Discover loops) depend on and must keep
	// getting forever. filter.Limit/filter.Offset, when set (Limit > 0
	// and/or Offset > 0), apply real SQL LIMIT/OFFSET pagination on top
	// of any DiscoverySource/ReachableSince filtering; this is strictly
	// opt-in — a zero Limit never truncates the result set.
	// filter.ReachableSince, when non-nil, further restricts results to
	// nodes with at least one reachable=true node_health row at or
	// after that time (see NodeFilter's doc comment) — also strictly
	// opt-in, a nil ReachableSince never filters anything out.
	// filter.Confirmed, when non-nil, further restricts results to
	// confirmed (PublicKey != nil) or unconfirmed (PublicKey == nil)
	// nodes only (see NodeFilter's doc comment) — also strictly
	// opt-in, a nil Confirmed never filters anything out. filter.Owned,
	// when non-nil, further restricts results by the pool-owned tag
	// predicate (see NodeFilter.Owned's doc comment) — also strictly
	// opt-in, a nil Owned never filters anything out.
	ListNodes(ctx context.Context, filter NodeFilter) ([]Node, error)

	// CountNodes returns the total number of nodes matching filter's
	// DiscoverySource/ReachableSince/Confirmed/HasHealthChecks (whichever are set — see
	// NodeFilter's doc comment on each), ignoring filter.Limit/filter.Offset — it always
	// reports the full matching population, for pagination metadata (e.g. "page N of M" /
	// has-more-pages checks) alongside a paginated ListNodes call using the same filter, or
	// for gauge-style counts (e.g. cmd/netmap's Prometheus poll-queue-backlog metrics) that
	// need a count without fetching every matching row.
	CountNodes(ctx context.Context, filter NodeFilter) (int, error)

	// ListDirectoryPage counts and pages the same directory snapshot.
	// Directory attribution depends on a string owner, independent of pool ownership.
	ListDirectoryPage(ctx context.Context, filter DirectoryFilter) ([]Node, int, error)

	// GetNode returns a single node by ID. Returns ErrNotFound if no such
	// node exists.
	GetNode(ctx context.Context, id uuid.UUID) (Node, error)

	// RecordHealthCheck inserts one health-check result row.
	RecordHealthCheck(ctx context.Context, in HealthCheckInput) error

	// GetNodeHistory returns the most recent limit health checks for a
	// node, newest first.
	GetNodeHistory(ctx context.Context, nodeID uuid.UUID, limit int) ([]HealthCheck, error)

	// GetNodeHistoryForNodes is the batch form of GetNodeHistory: for
	// each of nodeIDs, it returns that node's most recent limit health
	// checks (newest first), in a single query, avoiding an N+1 round
	// trip per node — the same "batch instead of per-ID loop" shape as
	// ListNodeAddressesForNodes above. The returned map always has one
	// entry per input nodeID, even if that node has zero recorded
	// health checks (an empty, non-nil slice, never a missing key). An
	// empty nodeIDs returns an empty map without querying at all. This
	// exists specifically to let a caller classify many nodes against
	// IsLikelyDead's "most recent 3, all failed" heuristic without
	// issuing one GetNodeHistory call per node (e.g.
	// cmd/netmap/metrics.go's poll-queue-backlog gauge refresh, which
	// classifies the entire unconfirmed-with-history node population on
	// every refresh tick).
	GetNodeHistoryForNodes(ctx context.Context, nodeIDs []uuid.UUID, limit int) (map[uuid.UUID][]HealthCheck, error)

	// GetRecentSuccessfulHealthChecks returns the most recent limit
	// health checks for a node that were reachable (reachable = true),
	// newest first — unlike GetNodeHistory, unreachable rows are
	// excluded entirely rather than just left with nil fields. This
	// exists because fields like PeerIdentityUpdatedAt (and Version,
	// Height, etc.) are only ever populated on a successful probe, so
	// callers that want the most recent *meaningful* value for one of
	// those fields (e.g. the node detail page's "identity last
	// updated" display) need the most recent successful check, not
	// just the most recent check of any kind, which may be a failed
	// probe with every such field nil.
	GetRecentSuccessfulHealthChecks(ctx context.Context, nodeID uuid.UUID, limit int) ([]HealthCheck, error)

	// GetLatestHealthCheck returns the single most recent node_health row for nodeID with
	// the given probeSource (regardless of reachable), or (nil, nil) if no such row exists
	// yet. Unlike GetNodeHistory (which returns the most recent rows across EVERY probe
	// source mixed together), this is scoped to one specific probeSource -- needed by the
	// /wallet-nodes dashboard page (internal/web), which must show the latest
	// storage.ProbeSourceWalletHTTP result specifically, not whatever the most recent
	// probe of ANY kind happened to be for a node that's also polled over gRPC/P2P.
	GetLatestHealthCheck(ctx context.Context, nodeID uuid.UUID, probeSource ProbeSource) (*HealthCheck, error)

	// RecordPeerEdgeObservation records a single directed peer-topology
	// edge observation. Unlike the old UpsertPeerEdge, this is a plain
	// append-only INSERT — no ON CONFLICT, no dedup, no updating of an
	// existing row. Every call creates a new peer_edge_observations row,
	// so repeated discovery-walk observations of the same (from, to) pair
	// accumulate as real history rather than overwriting a single
	// last_seen timestamp.
	//
	// meta is an optional variadic parameter (at most one value is meaningful; a caller
	// passes either zero or one) rather than a new required parameter, specifically so
	// every pre-existing call site keeps compiling unchanged. Only
	// internal/api/collector_report.go's applyCollectorReport ever passes a non-zero
	// PeerEdgeReportMeta (see its own doc comment for the Fix 4 attribution / Fix 3
	// idempotency rationale); every other caller (the local collector's own discovery
	// walk) omits it entirely, recorded as NULL on both columns.
	RecordPeerEdgeObservation(ctx context.Context, fromNodeID, toNodeID uuid.UUID, meta ...PeerEdgeReportMeta) error

	// PruneOldPeerEdgeObservations deletes peer_edge_observations rows with observed_at
	// older than olderThan, returning the total number of rows deleted. peer_edge_observations
	// is deliberately a plain (non-hypertable) table -- see 0012_report_batch_idempotency.sql's
	// doc comment for why it can't be converted to a TimescaleDB hypertable (the partial unique
	// index idx_peer_edge_observations_report_batch_id, used for ON CONFLICT DO NOTHING
	// idempotency by RecordPeerEdgeObservation, would need to include the partitioning column,
	// which would defeat the dedup it exists for) -- so this application-level batched delete is
	// this table's retention mechanism instead of a TimescaleDB retention policy like
	// node_health's (see 0016_node_health_retention_optional.sql).
	//
	// batchSize bounds how many rows a single DELETE statement removes at a time (deleting via
	// a subquery selecting up to batchSize candidate ids), looping until a delete removes fewer
	// than batchSize rows -- this avoids a single huge lock/transaction against a table that can
	// be many millions of rows and gigabytes in size. batchSize <= 0 is treated as an error by
	// the caller's default handling (see collector.Collector.PruneOldPeerEdgeObservations) --
	// this method itself performs no batchSize <= 0 special-casing beyond what a LIMIT of 0/
	// negative would naturally do in Postgres (LIMIT 0 returns no rows, so the loop would exit
	// immediately having deleted nothing, which is why the collector-level default belongs one
	// layer up rather than here).
	PruneOldPeerEdgeObservations(ctx context.Context, olderThan time.Time, batchSize int) (int64, error)

	// ListTopology returns nodes and edges for the graph view, with no
	// time-window filtering (every edge ever observed is treated as
	// "current" — see the pgStore implementation's doc comment for why).
	// A zero-value TopologyFilter (MaxNodes == 0) returns every node and
	// edge, unbounded. When filter.MaxNodes > 0, the result is capped to
	// the top MaxNodes nodes by total peer-degree (see TopologyFilter's
	// doc comment), and edges are filtered to only those between two
	// nodes both present in that capped set — the returned graph is
	// always self-consistent (no edge ever dangles to a node not also
	// returned).
	ListTopology(ctx context.Context, filter TopologyFilter) ([]Node, []PeerEdge, error)

	// TopPeeredNodes returns the nodes with the most distinct peers,
	// counting only peer-edge observations at or after since. A node's
	// Degree is the count of distinct other nodes it has an edge to OR
	// from (edges are directed, but "how many connections does this node
	// have" is treated as undirected for this ranking). Results are
	// ordered by Degree descending and capped at limit.
	TopPeeredNodes(ctx context.Context, since time.Time, limit int) ([]NodeDegree, error)

	// ListNodeEdges returns every peer_edges row (the peer_edge_observations
	// rollup view) where nodeID is either the from or to side, newest
	// first by last_seen, capped at limit (0 or negative defaults to 50).
	ListNodeEdges(ctx context.Context, nodeID uuid.UUID, limit int) ([]PeerEdge, error)

	// NetworkHeight returns the most common height value across the most
	// recent health check per node within the last 24h (mode of the
	// latest-per-node heights), and the number of nodes that value was
	// derived from. Returns (nil, 0, nil) if no health checks with a
	// non-nil height exist within that window.
	NetworkHeight(ctx context.Context) (*int64, int, error)

	// ListSeedCandidates returns nodes that are BOTH opted-in
	// (discovery_source IN ('registry_submitted', 'both')) AND have at
	// least one reachable=true node_health row at or after
	// (now() - since). This is the monero.fail-style "suggested seed
	// node" gate: opt-in alone is not enough, the node must also be
	// currently/recently healthy. A single SQL query (no N+1 loop)
	// joins nodes, a recency-filtered EXISTS against node_health, and
	// node_addresses. Nodes with a NULL public_key are excluded (a
	// peer_seeds line requires a real pubkey; a placeholder node
	// discovered by address alone can't produce one). Returns a
	// non-nil, empty slice (never nil) when nothing qualifies.
	ListSeedCandidates(ctx context.Context, since time.Duration) ([]SeedCandidate, error)

	// IsAddressPubliclyOptedIn reports whether address already belongs
	// to a node whose discovery_source is registry_submitted or both —
	// i.e. an address whose owner has already opted in to public
	// listing. This is the check used both when a new submission is
	// created (to block duplicate opt-in submissions) and again at
	// approval time (in case the address became opted-in in the
	// meantime, between submission and review).
	IsAddressPubliclyOptedIn(ctx context.Context, address string) (bool, error)

	// FindNodeByHost looks up an existing node purely by the HOST part of any of its
	// known addresses (node_addresses, falling back to nodes.address for rows that
	// predate node_addresses being consistently maintained -- same fallback convention
	// as UpsertDiscoveredNode/SetNodeWalletHTTPPortByAddress), ignoring port entirely.
	// This is the "link via public IP only" lookup the wallet-node registration flow
	// (POST /wallet-nodes) needs (see PendingWalletSubmission's doc comment) -- a
	// submitter provides only a host, never a full "host:port" address or this node's
	// internal ID, and this is how that host gets resolved to an already-known node.
	//
	// host must be an unbracketed host string (e.g. "1.2.3.4" or "2001:db8::1", NOT
	// "1.2.3.4:9000" or "[2001:db8::1]") -- matching is done against the host portion of
	// each stored "host:port"/"[host]:port" address string, split via the same
	// net.SplitHostPort convention every other address-classifying code path in this
	// codebase already uses (see internal/api/privacy.go's classifyAddress). If more
	// than one node happens to have an address with this host (unusual, but not
	// impossible -- e.g. a NAT/relay reused by two different peers over time), the
	// most-recently-seen match is returned; this is a reasonable, deterministic
	// tie-break for a rare edge case, not a case this method is expected to need to
	// disambiguate further.
	//
	// Returns (Node{}, false, nil) if no node has an address with this host at all --
	// this is NOT an error (the caller, e.g. handleCreateWalletNodeSubmission, treats a
	// false found as "reject with 404/409", not as an internal error).
	FindNodeByHost(ctx context.Context, host string) (node Node, found bool, err error)

	// CreatePendingSubmission records a new public node-submission for
	// review. If a PENDING submission for this exact address already
	// exists, its label/owner_tag are updated in place and its
	// submitted_at is bumped, rather than creating a second row (see
	// this method's implementation for why).
	CreatePendingSubmission(ctx context.Context, address string, label, ownerTag *string) (PendingSubmission, error)

	// ListPendingSubmissions returns submissions with the given exact
	// status. An empty status defaults to "pending" (the common case:
	// the review queue).
	ListPendingSubmissions(ctx context.Context, status string) ([]PendingSubmission, error)

	// GetPendingSubmission returns a single submission by ID. Returns
	// ErrNotFound if no such submission exists.
	GetPendingSubmission(ctx context.Context, id uuid.UUID) (PendingSubmission, error)

	// ApprovePendingSubmission marks submission id as approved, setting
	// reviewed_at and promoted_node_id. Returns an error if the
	// submission is not currently "pending" (a decision, once made,
	// can't be re-made).
	ApprovePendingSubmission(ctx context.Context, id uuid.UUID, promotedNodeID uuid.UUID) error

	// RejectPendingSubmission marks submission id as rejected, setting
	// reviewed_at and rejection_reason (may be nil). Returns an error if
	// the submission is not currently "pending".
	RejectPendingSubmission(ctx context.Context, id uuid.UUID, reason *string) error

	// RecordSubmissionProbeResult records the outcome of a best-effort
	// connectivity probe run against a still-pending submission at
	// creation time. It intentionally only ever touches
	// pending_submissions — never node_health or nodes — since the
	// submission isn't approved.
	RecordSubmissionProbeResult(ctx context.Context, id uuid.UUID, reachable bool) error

	// CountPendingSubmissions returns the number of submissions currently
	// in the 'pending' state, used to enforce a hard cap on unreviewed
	// queue size (abuse-mitigation: prevents unbounded growth from spam).
	CountPendingSubmissions(ctx context.Context) (int, error)

	// GetGeoIPCache returns the currently-cached geoip_cache row for
	// every ip in ips that has one, keyed by ip. An ip with no cache
	// entry yet is simply absent from the returned map (never a
	// zero-value GeoIPEntry) -- callers (see
	// internal/collector.staleGeoIPs) rely on a missing key meaning
	// "never looked up", distinct from a present-but-LookupFailed
	// entry. An empty ips returns an empty map without querying at
	// all.
	GetGeoIPCache(ctx context.Context, ips []string) (map[string]GeoIPEntry, error)

	// UpsertGeoIPCache inserts or updates one geoip_cache row per entry
	// in entries (keyed by entry.IP), overwriting
	// latitude/longitude/city/country/looked_up_at/lookup_failed
	// unconditionally on conflict -- there is no merge semantics here,
	// unlike e.g. UpsertDiscoveredNode's tag-merging: a fresh lookup
	// result (successful or failed) always fully replaces whatever was
	// cached before for that IP.
	UpsertGeoIPCache(ctx context.Context, entries []GeoIPEntry) error

	// SetNodeWalletHTTPPort sets (port non-nil) or clears (port nil) the wallet_http_port
	// column for the node with the given id. See storage.Node.WalletHTTPPort's doc comment
	// for the hard, non-negotiable safety rule this is one half of enforcing: this is one of
	// exactly two methods in the whole Store interface permitted to write this column at
	// all, and it must never be called with a value derived from anything other than an
	// explicit, operator/submitter-supplied port. The sole caller is
	// internal/api/api.go's handleApproveSubmission, carrying a public submission's own
	// explicit wallet_http_port field through onto the newly-promoted node.
	SetNodeWalletHTTPPort(ctx context.Context, id uuid.UUID, port *int) error

	// SetNodeWalletHTTPPortByAddress is SetNodeWalletHTTPPort's address-keyed sibling --
	// see that method's doc comment for the shared hard safety rule. It exists because its
	// sole caller, internal/collector's owned-node reconciliation (see
	// Collector.OwnedWalletHTTPPorts/syncOwnedWalletHTTPPorts), knows a node only by its
	// configured P2P address (from NETMAP_OWNED_WALLET_HTTP_ADDRESSES), not yet its
	// internal id -- the node may not even have been discovered/created yet. Looks the node
	// up the same way UpsertDiscoveredNode does (node_addresses first, falling back to
	// nodes.address), and reports found=false with no error if no node exists for that
	// address yet, rather than creating a placeholder node just to attach a port to it --
	// the caller is expected to simply retry on a later pass once the node exists.
	SetNodeWalletHTTPPortByAddress(ctx context.Context, address string, port int) (found bool, err error)

	// WalletHTTPUptime returns the fraction (0.0-1.0) of storage.ProbeSourceWalletHTTP
	// node_health rows for nodeID within the last `since` duration that were
	// reachable = true, and the number of such rows that fraction was derived from.
	// Returns (nil, 0, nil) if zero such rows exist within the window -- there is no
	// pre-existing "uptime%" computation anywhere else in this codebase to reuse for this
	// (verified before implementing: this feature introduces the concept from scratch), so
	// this mirrors NetworkHeight's own "insufficient data -> nil" fallback convention and
	// its 24h lookback window (the closest existing precedent for "how far back do we look
	// for a health-derived aggregate") rather than inventing an unrelated one. Used only by
	// the /wallet-nodes dashboard page (internal/web).
	WalletHTTPUptime(ctx context.Context, nodeID uuid.UUID, since time.Duration) (*float64, int, error)

	// CreatePendingWalletSubmission records a new public wallet-node registration for
	// review (see PendingWalletSubmission's doc comment for the full flow/rationale).
	// host must be non-empty and walletHTTPPort must already be a validated 1-65535 port
	// -- this method itself does not re-validate either (see
	// handleCreateWalletNodeSubmission for where that happens); it errors only on an
	// empty host, as a defensive minimum. If a PENDING submission for this exact host
	// already exists, its wallet_http_port is updated in place and its submitted_at is
	// bumped, rather than creating a second row -- mirroring CreatePendingSubmission's
	// own "update in place" behavior for the exact same reason (a partial unique index
	// on (host) WHERE status = 'pending' enforces this at the database level too).
	CreatePendingWalletSubmission(ctx context.Context, host string, walletHTTPPort int) (PendingWalletSubmission, error)

	// ListPendingWalletSubmissions returns wallet-node submissions with the given exact
	// status, newest-submitted first. An empty status defaults to "pending" (the review
	// queue) -- mirrors ListPendingSubmissions exactly.
	ListPendingWalletSubmissions(ctx context.Context, status string) ([]PendingWalletSubmission, error)

	// GetPendingWalletSubmission returns a single wallet-node submission by ID. Returns
	// ErrNotFound if no such submission exists.
	GetPendingWalletSubmission(ctx context.Context, id uuid.UUID) (PendingWalletSubmission, error)

	// RecordWalletSubmissionProbeResult records the outcome of a best-effort,
	// non-blocking, INFORMATIONAL-ONLY connectivity probe run against a still-pending
	// wallet-node submission at creation time -- mirrors RecordSubmissionProbeResult
	// exactly (same "no status guard, no error on zero rows affected" race-tolerance,
	// since the submission may have already been reviewed by the time this finishes).
	// This is NEVER the approval-gating probe (see ApprovePendingWalletSubmission for
	// that) and never touches node_health/nodes.
	RecordWalletSubmissionProbeResult(ctx context.Context, id uuid.UUID, reachable bool) error

	// ApprovePendingWalletSubmission marks wallet-node submission id as approved,
	// setting reviewed_at, promoted_node_id, and the "permissions matrix" probe outcome
	// fields (probe_succeeded = true, probe_checked_at = now(), probe_is_synced/
	// probe_height from outcome) -- see PendingWalletSubmission's doc comment for what
	// those fields mean. It does NOT itself set nodes.wallet_http_port -- that is a
	// separate Store.SetNodeWalletHTTPPort call the caller (handleApproveWalletSubmission)
	// makes alongside this one, inside the same handler, AFTER its own synchronous
	// sanity probe has already succeeded; by the time this method is ever called, the
	// probe that outcome describes has already passed. Returns an error if the
	// submission is not currently "pending", mirroring ApprovePendingSubmission's guard.
	ApprovePendingWalletSubmission(ctx context.Context, id uuid.UUID, promotedNodeID uuid.UUID, outcome WalletProbeOutcome) error

	// RejectPendingWalletSubmission marks wallet-node submission id as rejected, setting
	// reviewed_at and rejection_reason (may be nil). Mirrors RejectPendingSubmission's
	// guard exactly: errors if the submission is not currently "pending".
	RejectPendingWalletSubmission(ctx context.Context, id uuid.UUID, reason *string) error
}

// DefaultSeedHealthWindow is the default "currently healthy" recency
// window ListSeedCandidates (and the API endpoints built on it, see
// internal/api's handleListSeedCandidates/handleConfigPeerSeeds) use to
// decide whether an opted-in node counts as a suggested seed node. This
// project's poll cadence for a regular node is PollIntervalGeneric = 2h
// (see internal/collector/collector.go) — a node that's simply due for
// its next scheduled poll, not actually unreachable, could otherwise go
// up to ~2h without a fresh node_health row. 3h gives one full poll
// cycle of slack (survives a single missed/delayed poll) while staying
// tight enough that a node that's actually been down for anywhere close
// to a day is correctly excluded: a real "reachable right now" signal,
// not stale data.
const DefaultSeedHealthWindow = 3 * time.Hour

// ErrNotFound is returned by GetNode when no node with the given ID exists.
var ErrNotFound = fmt.Errorf("storage: not found")

// pgStore is the Postgres-backed Store implementation.
type pgStore struct {
	pool *pgxpool.Pool
}

// New returns a Store backed by a Postgres connection pool for dsn. It does
// not run migrations; call Migrate explicitly once the Store is
// constructed.
func New(ctx context.Context, dsn string) (Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: create pool: %w", err)
	}

	s := &pgStore{pool: pool}
	if err := s.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("storage: ping: %w", err)
	}
	return s, nil
}

// Ping checks connectivity to Postgres.
func (s *pgStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Close releases the connection pool.
func (s *pgStore) Close() error {
	s.pool.Close()
	return nil
}

// Migrate applies pending schema migrations.
func (s *pgStore) Migrate(ctx context.Context) error {
	return migrate(ctx, s.pool)
}

// nodeColumns is the column list, in order, matching scanNode's Scan calls.
const nodeColumns = "id, address, public_key, discovery_source, tags, label, first_seen, last_seen, wallet_http_port"

// rowQuerier is the subset of *pgxpool.Pool's and pgx.Tx's method sets that
// getNodeByID needs, letting it run against either a plain pool query or a
// query scoped inside an in-flight transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// scanNode scans one nodeColumns-shaped row into a Node.
func scanNode(row pgx.Row) (Node, error) {
	var n Node
	var tagsOut []byte
	if err := row.Scan(&n.ID, &n.Address, &n.PublicKey, &n.DiscoverySource, &tagsOut, &n.Label, &n.FirstSeen, &n.LastSeen, &n.WalletHTTPPort); err != nil {
		return Node{}, err
	}
	if err := json.Unmarshal(tagsOut, &n.Tags); err != nil {
		return Node{}, fmt.Errorf("storage: unmarshal tags: %w", err)
	}
	return n, nil
}

// getNodeByID fetches a single node by id via q (a pool or an in-flight
// transaction), returning ErrNotFound if no such node exists.
func getNodeByID(ctx context.Context, q rowQuerier, id uuid.UUID) (Node, error) {
	row := q.QueryRow(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = $1", id)
	n, err := scanNode(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Node{}, ErrNotFound
		}
		return Node{}, fmt.Errorf("storage: get node: %w", err)
	}
	return n, nil
}

// ensureNodeAddress upserts a node_addresses row for (nodeID, address),
// bumping last_seen if the row already exists.
func ensureNodeAddress(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, address string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO node_addresses (node_id, address, first_seen, last_seen)
		VALUES ($1, $2, now(), now())
		ON CONFLICT (node_id, address) DO UPDATE SET last_seen = now()
	`, nodeID, address)
	if err != nil {
		return fmt.Errorf("storage: upsert node_addresses: %w", err)
	}
	return nil
}

// bumpNodeSeen bumps a node's last_seen and merges discoverySource into
// its stored discovery_source (to DiscoverySourceBoth if they differ),
// mirroring the old UpsertNode's merge semantics.
func bumpNodeSeen(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, discoverySource DiscoverySource) error {
	_, err := tx.Exec(ctx, `
		UPDATE nodes SET
			discovery_source = CASE WHEN discovery_source = $1 THEN discovery_source ELSE 'both' END,
			last_seen = now()
		WHERE id = $2
	`, string(discoverySource), nodeID)
	if err != nil {
		return fmt.Errorf("storage: bump node last_seen: %w", err)
	}
	return nil
}

// insertConfirmedNode inserts a brand-new node row with a confirmed
// public_key set from the start, plus its node_addresses row, and returns
// the new node's id. Used by UpsertConfirmedNode's case (a) (brand new
// pubkey + brand new address) and its mirror image under the
// address-claimed-by-a-different-node inconsistency handling.
func insertConfirmedNode(ctx context.Context, tx pgx.Tx, address string, publicKey []byte, discoverySource DiscoverySource) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `
		INSERT INTO nodes (address, public_key, discovery_source, tags, label, first_seen, last_seen)
		VALUES ($1, $2, $3, '{}'::jsonb, NULL, now(), now())
		RETURNING id
	`, address, publicKey, string(discoverySource)).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("storage: insert confirmed node: %w", err)
	}
	if err := ensureNodeAddress(ctx, tx, id, address); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// mergeNodeInto retires placeholderID into confirmedID: every
// node_addresses/peer_edge_observations/node_health/pending_submissions.promoted_node_id/
// pending_wallet_submissions.promoted_node_id row referencing placeholderID is repointed at
// confirmedID (deleting any
// node_addresses row that would otherwise collide with confirmedID's own
// UNIQUE(node_id, address) constraint, and any peer_edge_observations row
// that would otherwise collide with confirmedID's own
// idx_peer_edge_observations_report_batch_id partial unique index — see
// 0012_report_batch_idempotency.sql — on (from_node_id, to_node_id,
// report_batch_id)), placeholderID's nodes row is deleted, and
// confirmedID's last_seen is bumped. Called from within an existing
// transaction (tx) — the caller is responsible for Commit/Rollback.
func mergeNodeInto(ctx context.Context, tx pgx.Tx, placeholderID, confirmedID uuid.UUID) error {
	// Drop any of the placeholder's node_addresses rows that would
	// collide with an address confirmedID already has, before
	// repointing the rest — UPDATE ... SET node_id = confirmedID would
	// otherwise violate UNIQUE(node_id, address) for those rows.
	if _, err := tx.Exec(ctx, `
		DELETE FROM node_addresses na
		WHERE na.node_id = $1
		  AND EXISTS (SELECT 1 FROM node_addresses na2 WHERE na2.node_id = $2 AND na2.address = na.address)
	`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: dedupe node_addresses: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE node_addresses SET node_id = $2 WHERE node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint node_addresses: %w", err)
	}
	// Drop any of the placeholder's peer_edge_observations rows (as the
	// from_node_id side) that would collide with a row confirmedID
	// already has for the same (to_node_id, report_batch_id) —
	// mirroring the node_addresses dedupe above. This only ever
	// discards a genuine duplicate of the batch-idempotency unique
	// index (report_batch_id IS NOT NULL); rows with report_batch_id ==
	// NULL never collide (the index is partial), so distinct historical
	// observations without a batch id are never dropped. The dropped
	// row carries no information the surviving row doesn't already
	// have — same directed edge, same report batch.
	if _, err := tx.Exec(ctx, `
		DELETE FROM peer_edge_observations peo
		WHERE peo.from_node_id = $1
		  AND peo.report_batch_id IS NOT NULL
		  AND EXISTS (
		      SELECT 1 FROM peer_edge_observations peo2
		      WHERE peo2.from_node_id = $2
		        AND peo2.to_node_id = peo.to_node_id
		        AND peo2.report_batch_id = peo.report_batch_id
		  )
	`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: dedupe peer_edge_observations.from_node_id: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE peer_edge_observations SET from_node_id = $2 WHERE from_node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint peer_edge_observations.from_node_id: %w", err)
	}
	// Same dedupe, mirrored for the to_node_id side (this is the
	// direction that hit SQLSTATE 23505 in production — see
	// mergenode-idempotency-bug-brief.md). Runs after the from_node_id
	// repoint above, so it correctly sees any rows that step already
	// repointed onto confirmedID.
	if _, err := tx.Exec(ctx, `
		DELETE FROM peer_edge_observations peo
		WHERE peo.to_node_id = $1
		  AND peo.report_batch_id IS NOT NULL
		  AND EXISTS (
		      SELECT 1 FROM peer_edge_observations peo2
		      WHERE peo2.to_node_id = $2
		        AND peo2.from_node_id = peo.from_node_id
		        AND peo2.report_batch_id = peo.report_batch_id
		  )
	`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: dedupe peer_edge_observations.to_node_id: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE peer_edge_observations SET to_node_id = $2 WHERE to_node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint peer_edge_observations.to_node_id: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE node_health SET node_id = $2 WHERE node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint node_health: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE pending_submissions SET promoted_node_id = $2 WHERE promoted_node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint pending_submissions.promoted_node_id: %w", err)
	}
	// pending_wallet_submissions.promoted_node_id gets the exact same FK-repoint
	// treatment as pending_submissions.promoted_node_id just above -- this table is
	// referenced by FK to nodes(id) too (see 0014_wallet_node_submissions.sql), and a
	// wallet-node submission's linked node can itself later be retired into another
	// node's id via this exact merge path (e.g. the linked node gets its pubkey
	// confirmed after the wallet submission was already approved against it).
	if _, err := tx.Exec(ctx, `UPDATE pending_wallet_submissions SET promoted_node_id = $2 WHERE promoted_node_id = $1`, placeholderID, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: repoint pending_wallet_submissions.promoted_node_id: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM nodes WHERE id = $1`, placeholderID); err != nil {
		return fmt.Errorf("storage: merge: delete placeholder node: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE nodes SET last_seen = now() WHERE id = $1`, confirmedID); err != nil {
		return fmt.Errorf("storage: merge: bump confirmed last_seen: %w", err)
	}
	return nil
}

func (s *pgStore) UpsertDiscoveredNode(ctx context.Context, address string, discoverySource DiscoverySource, tags map[string]any, label *string) (Node, error) {
	if address == "" {
		return Node{}, fmt.Errorf("storage: address is required")
	}
	if discoverySource == "" {
		return Node{}, fmt.Errorf("storage: discovery_source is required")
	}
	if tags == nil {
		tags = map[string]any{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Node{}, fmt.Errorf("storage: marshal tags: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Node{}, fmt.Errorf("storage: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	var nodeID uuid.UUID
	found := true
	if err := tx.QueryRow(ctx, `SELECT node_id FROM node_addresses WHERE address = $1`, address).Scan(&nodeID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return Node{}, fmt.Errorf("storage: lookup node by address: %w", err)
		}
		// Fall back to nodes.address for addresses that predate
		// node_addresses being consistently maintained (e.g. rows only
		// touched by 0006_pubkey_identity.sql's one-time backfill).
		if err := tx.QueryRow(ctx, `SELECT id FROM nodes WHERE address = $1 LIMIT 1`, address).Scan(&nodeID); err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				return Node{}, fmt.Errorf("storage: lookup node by address: %w", err)
			}
			found = false
		}
	}

	if !found {
		if err := tx.QueryRow(ctx, `
			INSERT INTO nodes (address, discovery_source, tags, label, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, now(), now())
			RETURNING id
		`, address, string(discoverySource), tagsJSON, label).Scan(&nodeID); err != nil {
			return Node{}, fmt.Errorf("storage: insert discovered node: %w", err)
		}
	} else {
		if _, err := tx.Exec(ctx, `
			UPDATE nodes SET
				discovery_source = CASE WHEN discovery_source = $1 THEN discovery_source ELSE 'both' END,
				tags = tags || $2,
				label = COALESCE($3, label),
				last_seen = now()
			WHERE id = $4
		`, string(discoverySource), tagsJSON, label, nodeID); err != nil {
			return Node{}, fmt.Errorf("storage: update discovered node: %w", err)
		}
	}

	if err := ensureNodeAddress(ctx, tx, nodeID, address); err != nil {
		return Node{}, err
	}

	n, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return Node{}, fmt.Errorf("storage: get upserted node: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return Node{}, fmt.Errorf("storage: commit: %w", err)
	}
	return n, nil
}

// UpsertConfirmedNode records a node we've successfully, directly probed
// and confirmed the real pubkey of, reached at address. Four cases,
// determined by whether a row already exists with public_key = publicKey
// ("foundByPubkey") and/or whether address is already associated with some
// node ("foundByAddr", via node_addresses or, as a fallback, nodes.address
// directly):
//
//   - (a) !foundByPubkey && !foundByAddr: brand new pubkey and brand new
//     address — create a new confirmed node row plus its node_addresses
//     row.
//   - (b) foundByPubkey && (!foundByAddr || same node both ways): known
//     pubkey; address is either new to it or already tied to it — ensure
//     the node_addresses row exists and bump last_seen. The node's id
//     never changes.
//   - (c) !foundByPubkey && foundByAddr, and address's node is a
//     placeholder (public_key IS NULL): promote that row in place —
//     UPDATE nodes SET public_key = ... WHERE id = placeholder.id — so
//     the placeholder's id (and all history recorded against it) is
//     preserved.
//   - (d) foundByPubkey && foundByAddr && the two resolve to different
//     node ids, and address's node is a placeholder: MERGE. The
//     placeholder is retired into the already-confirmed node (see
//     mergeNodeInto) — its node_addresses/peer_edge_observations/
//     node_health rows are repointed at the confirmed node's id and the
//     placeholder's nodes row is deleted. The surviving id is the
//     already-confirmed node's id.
//
// Two further, non-nominal branches handle a real-network inconsistency
// (the same address reported by two different already-confirmed pubkeys —
// e.g. two nodes behind the same NAT/relay at different times) without
// corrupting either existing node: the new pubkey/address pairing is
// attached to (or creates) the node for publicKey, and the other node is
// left untouched. See the case analysis inline below for exactly which
// branch that falls into.
//
// The entire operation runs inside a single transaction so a failure
// partway through the merge case cannot leave a half-repointed state.
func (s *pgStore) UpsertConfirmedNode(ctx context.Context, address string, publicKey []byte, discoverySource DiscoverySource) (Node, error) {
	if address == "" {
		return Node{}, fmt.Errorf("storage: address is required")
	}
	if len(publicKey) == 0 {
		return Node{}, fmt.Errorf("storage: public_key is required")
	}
	if discoverySource == "" {
		return Node{}, fmt.Errorf("storage: discovery_source is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Node{}, fmt.Errorf("storage: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	var byPubkeyID uuid.UUID
	foundByPubkey := true
	if err := tx.QueryRow(ctx, `SELECT id FROM nodes WHERE public_key = $1`, publicKey).Scan(&byPubkeyID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return Node{}, fmt.Errorf("storage: lookup node by pubkey: %w", err)
		}
		foundByPubkey = false
	}

	var addrNodeID uuid.UUID
	var addrPubKey []byte
	foundByAddr := true
	if err := tx.QueryRow(ctx, `
		SELECT n.id, n.public_key FROM node_addresses na
		JOIN nodes n ON n.id = na.node_id
		WHERE na.address = $1
		LIMIT 1
	`, address).Scan(&addrNodeID, &addrPubKey); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return Node{}, fmt.Errorf("storage: lookup node by address: %w", err)
		}
		// Fall back to nodes.address, same reasoning as
		// UpsertDiscoveredNode's fallback.
		if err := tx.QueryRow(ctx, `SELECT id, public_key FROM nodes WHERE address = $1 LIMIT 1`, address).Scan(&addrNodeID, &addrPubKey); err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				return Node{}, fmt.Errorf("storage: lookup node by address: %w", err)
			}
			foundByAddr = false
		}
	}

	var nodeID uuid.UUID

	switch {
	case foundByPubkey && (!foundByAddr || addrNodeID == byPubkeyID):
		// (b): known pubkey; address is new to it, or already tied to
		// it. Node id never changes.
		nodeID = byPubkeyID
		if err := ensureNodeAddress(ctx, tx, nodeID, address); err != nil {
			return Node{}, err
		}
		if err := bumpNodeSeen(ctx, tx, nodeID, discoverySource); err != nil {
			return Node{}, err
		}

	case foundByPubkey && foundByAddr:
		// addrNodeID != byPubkeyID here (the same-id case is handled
		// above).
		if addrPubKey == nil {
			// (d): address's placeholder must be merged into the
			// already-confirmed node.
			if err := mergeNodeInto(ctx, tx, addrNodeID, byPubkeyID); err != nil {
				return Node{}, err
			}
			nodeID = byPubkeyID
		} else {
			// addrPubKey is necessarily != publicKey: the partial
			// unique index on nodes.public_key guarantees no two rows
			// share a non-null pubkey, and we already know
			// addrNodeID != byPubkeyID. This means address is claimed
			// by two different already-confirmed nodes — a real-network
			// inconsistency (e.g. a shared NAT/relay/onion address seen
			// from two distinct nodes at different times), not a bug in
			// this code. Attach it to the publicKey node instead of
			// touching the other, already-confirmed node.
			log.Printf("storage: address %s already belongs to a different confirmed node (pubkey %x); attaching it to pubkey %x instead", address, addrPubKey, publicKey)
			nodeID = byPubkeyID
			if err := ensureNodeAddress(ctx, tx, nodeID, address); err != nil {
				return Node{}, err
			}
			if err := bumpNodeSeen(ctx, tx, nodeID, discoverySource); err != nil {
				return Node{}, err
			}
		}

	case foundByAddr:
		// !foundByPubkey here.
		if addrPubKey == nil {
			// (c): promote the placeholder in place, preserving its id
			// (and thus all history already recorded against it).
			if _, err := tx.Exec(ctx, `
				UPDATE nodes SET
					public_key = $1,
					discovery_source = CASE WHEN discovery_source = $2 THEN discovery_source ELSE 'both' END,
					last_seen = now()
				WHERE id = $3
			`, publicKey, string(discoverySource), addrNodeID); err != nil {
				return Node{}, fmt.Errorf("storage: promote placeholder node: %w", err)
			}
			nodeID = addrNodeID
			if err := ensureNodeAddress(ctx, tx, nodeID, address); err != nil {
				return Node{}, err
			}
		} else {
			// addrPubKey is necessarily != publicKey (no row has
			// publicKey, per !foundByPubkey). address already belongs to
			// a different already-confirmed node — the same
			// inconsistency as above, mirrored: since no node yet exists
			// for publicKey, create a brand new one rather than
			// corrupting the existing node at this address.
			log.Printf("storage: address %s already belongs to a different confirmed node (pubkey %x); creating a separate node for pubkey %x", address, addrPubKey, publicKey)
			newID, err := insertConfirmedNode(ctx, tx, address, publicKey, discoverySource)
			if err != nil {
				return Node{}, err
			}
			nodeID = newID
		}

	default:
		// (a): !foundByPubkey && !foundByAddr — brand new pubkey and
		// brand new address.
		newID, err := insertConfirmedNode(ctx, tx, address, publicKey, discoverySource)
		if err != nil {
			return Node{}, err
		}
		nodeID = newID
	}

	n, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return Node{}, fmt.Errorf("storage: get upserted node: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return Node{}, fmt.Errorf("storage: commit: %w", err)
	}
	return n, nil
}

// UpsertConfirmedNodeByPubKey is UpsertConfirmedNode's address-less
// sibling — see its doc comment on the Store interface for the full
// rationale. It never looks up or touches node_addresses/nodes.address
// for an existing row, and creates address = "" (never NULL — nodes.address
// remains NOT NULL, see 0001_init.sql/0006_pubkey_identity.sql) for a
// brand-new row.
func (s *pgStore) UpsertConfirmedNodeByPubKey(ctx context.Context, publicKey []byte, discoverySource DiscoverySource) (Node, error) {
	if len(publicKey) == 0 {
		return Node{}, fmt.Errorf("storage: public_key is required")
	}
	if discoverySource == "" {
		return Node{}, fmt.Errorf("storage: discovery_source is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Node{}, fmt.Errorf("storage: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	var nodeID uuid.UUID
	found := true
	if err := tx.QueryRow(ctx, `SELECT id FROM nodes WHERE public_key = $1`, publicKey).Scan(&nodeID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return Node{}, fmt.Errorf("storage: lookup node by pubkey: %w", err)
		}
		found = false
	}

	if found {
		if err := bumpNodeSeen(ctx, tx, nodeID, discoverySource); err != nil {
			return Node{}, err
		}
	} else {
		if err := tx.QueryRow(ctx, `
			INSERT INTO nodes (address, public_key, discovery_source, tags, label, first_seen, last_seen)
			VALUES ('', $1, $2, '{}'::jsonb, NULL, now(), now())
			RETURNING id
		`, publicKey, string(discoverySource)).Scan(&nodeID); err != nil {
			return Node{}, fmt.Errorf("storage: insert confirmed node (no address): %w", err)
		}
	}

	n, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return Node{}, fmt.Errorf("storage: get upserted node: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return Node{}, fmt.Errorf("storage: commit: %w", err)
	}
	return n, nil
}

func (s *pgStore) ListNodeAddresses(ctx context.Context, nodeID uuid.UUID) ([]NodeAddress, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, node_id, address, first_seen, last_seen
		FROM node_addresses
		WHERE node_id = $1
		ORDER BY first_seen
	`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("storage: list node addresses: %w", err)
	}
	defer rows.Close()

	addrs := []NodeAddress{}
	for rows.Next() {
		var a NodeAddress
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Address, &a.FirstSeen, &a.LastSeen); err != nil {
			return nil, fmt.Errorf("storage: scan node address: %w", err)
		}
		addrs = append(addrs, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list node addresses: %w", err)
	}
	return addrs, nil
}

// ListNodeAddressesForNodes is the batch form of ListNodeAddresses. It
// initializes an empty-slice map entry for every input nodeID up front
// (so a node with zero addresses still gets an empty-slice entry, never a
// missing key), then fills in rows from a single
// `WHERE node_id = ANY($1)` query. An empty nodeIDs returns an empty map
// without querying at all.
func (s *pgStore) ListNodeAddressesForNodes(ctx context.Context, nodeIDs []uuid.UUID) (map[uuid.UUID][]NodeAddress, error) {
	out := make(map[uuid.UUID][]NodeAddress, len(nodeIDs))
	for _, id := range nodeIDs {
		out[id] = []NodeAddress{}
	}
	if len(nodeIDs) == 0 {
		return out, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, node_id, address, first_seen, last_seen
		FROM node_addresses
		WHERE node_id = ANY($1)
		ORDER BY node_id, first_seen
	`, nodeIDs)
	if err != nil {
		return nil, fmt.Errorf("storage: list node addresses for nodes: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var a NodeAddress
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Address, &a.FirstSeen, &a.LastSeen); err != nil {
			return nil, fmt.Errorf("storage: scan node address: %w", err)
		}
		out[a.NodeID] = append(out[a.NodeID], a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list node addresses for nodes: %w", err)
	}
	return out, nil
}

// nodeFilterClauses builds the SQL WHERE clauses (and corresponding query args, starting at
// $1) for every NodeFilter field that filters row-membership (DiscoverySource, ReachableSince,
// Confirmed, HasHealthChecks, Owned, Owner) -- deliberately NOT Limit/Offset, which are
// pagination, not a membership filter, and so are applied separately by each caller (ListNodes
// only -- see CountNodes' own doc comment on why it always ignores them). Shared by ListNodes
// and CountNodes so the two can never drift apart on what "matching filter" means -- see
// CountNodes' prior bug (it silently ignored Confirmed/HasHealthChecks entirely, only ever
// filtering by DiscoverySource) that motivated pulling this out into one shared helper instead
// of two independently-maintained copies of the same WHERE-clause logic.
func nodeFilterClauses(filter NodeFilter) (clauses []string, args []any) {
	if filter.DiscoverySource != "" {
		args = append(args, string(filter.DiscoverySource))
		clauses = append(clauses, fmt.Sprintf("discovery_source = $%d", len(args)))
	}

	if filter.ReachableSince != nil {
		args = append(args, *filter.ReachableSince)
		clauses = append(clauses, fmt.Sprintf("EXISTS (SELECT 1 FROM node_health nh WHERE nh.node_id = nodes.id AND nh.reachable AND nh.ts >= $%d)", len(args)))
	}

	if filter.Confirmed != nil {
		if *filter.Confirmed {
			clauses = append(clauses, "public_key IS NOT NULL")
		} else {
			clauses = append(clauses, "public_key IS NULL")
		}
	}

	if filter.HasHealthChecks != nil {
		exists := "EXISTS (SELECT 1 FROM node_health nh WHERE nh.node_id = nodes.id)"
		if *filter.HasHealthChecks {
			clauses = append(clauses, exists)
		} else {
			clauses = append(clauses, "NOT "+exists)
		}
	}

	if filter.Owned != nil {
		// Mirrors collector.isPoolOwned's exact predicate (see
		// NodeFilter.Owned's doc comment): tags @> '{"pool_owned":
		// true}' only matches a genuine JSON boolean true (not the
		// string "true", not false) — jsonb containment compares by
		// value AND type, same as isPoolOwned's `v.(bool)` type
		// assertion in Go. The owner half additionally checks
		// jsonb_typeof(...) = 'string' before comparing != '' so a
		// non-string owner value (e.g. a stray number) isn't
		// miscounted as owned via ->>'s implicit text cast, again
		// matching isPoolOwned's `v.(string)` type assertion exactly.
		// The whole OR is wrapped in COALESCE(..., false): a node
		// with no "owner" key at all makes jsonb_typeof(tags->'owner')
		// SQL NULL, and `false OR NULL` is NULL (not false) under
		// three-valued logic — without the COALESCE, ListNodes would
		// fail to scan that NULL into filter.Owned's bool column
		// (or, for Owned: false, would wrongly exclude every node
		// with no owner key under `NOT NULL` also being NULL) instead
		// of correctly resolving to "not owned".
		//
		// Expressed as a full SQL/JSONB clause (rather than the
		// "fetch Confirmed: true, then filter in-memory with
		// isPoolOwned" alternative floated in this repo's
		// discovery-starvation brief) since it's a direct, minimal
		// mirror of the existing Confirmed/HasHealthChecks clauses
		// above and keeps ListNodes as the single source of truth for
		// every NodeFilter field, rather than splitting "owned" logic
		// between a SQL confirmed-filter and a Go-side helper.
		ownedPredicate := `COALESCE(tags @> '{"pool_owned": true}'::jsonb OR (jsonb_typeof(tags->'owner') = 'string' AND tags->>'owner' <> ''), false)`
		if *filter.Owned {
			clauses = append(clauses, ownedPredicate)
		} else {
			clauses = append(clauses, "NOT "+ownedPredicate)
		}
	}

	if filter.HasWalletHTTPPort != nil {
		if *filter.HasWalletHTTPPort {
			clauses = append(clauses, "wallet_http_port IS NOT NULL")
		} else {
			clauses = append(clauses, "wallet_http_port IS NULL")
		}
	}

	if filter.Owner != "" {
		// Exact match, parameterized, on tags->>'owner' -- an
		// attribution tag, not a search field, so deliberately no
		// ILIKE/substring matching (see NodeFilter.Owner's doc
		// comment).
		args = append(args, filter.Owner)
		clauses = append(clauses, fmt.Sprintf("tags->>'owner' = $%d", len(args)))
	}

	return clauses, args
}

func (s *pgStore) ListNodes(ctx context.Context, filter NodeFilter) ([]Node, error) {
	query := "SELECT " + nodeColumns + " FROM nodes"
	clauses, args := nodeFilterClauses(filter)

	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}

	query += " ORDER BY address"

	// Limit/Offset are strictly opt-in (see NodeFilter's doc comment): a
	// zero Limit never truncates the result set, since internal callers
	// (e.g. the collector's Poll/Discover loops) rely on a zero-value
	// filter returning every node, unpaginated, forever.
	if filter.Limit > 0 {
		args = append(args, filter.Limit)
		query += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if filter.Offset > 0 {
		args = append(args, filter.Offset)
		query += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list nodes: %w", err)
	}
	defer rows.Close()

	nodes := []Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan node: %w", err)
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list nodes: %w", err)
	}
	return nodes, nil
}

// CountNodes returns the total number of nodes matching filter's
// DiscoverySource/ReachableSince/Confirmed/HasHealthChecks/Owned/Owner (whichever are set --
// see nodeFilterClauses, shared with ListNodes so the two can never drift apart on what
// "matching filter" means), ignoring filter.Limit/filter.Offset entirely -- it always reports
// the full matching population.
func (s *pgStore) CountNodes(ctx context.Context, filter NodeFilter) (int, error) {
	query := "SELECT count(*) FROM nodes"
	clauses, args := nodeFilterClauses(filter)
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}

	var count int
	if err := s.pool.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("storage: count nodes: %w", err)
	}
	return count, nil
}

func (s *pgStore) GetNode(ctx context.Context, id uuid.UUID) (Node, error) {
	return getNodeByID(ctx, s.pool, id)
}

func (s *pgStore) RecordHealthCheck(ctx context.Context, in HealthCheckInput) error {
	if in.ProbeSource == "" {
		return fmt.Errorf("storage: probe_source is required")
	}

	// Idempotency check (Fix 3, see 0012_report_batch_idempotency.sql's doc comment for why
	// this is a plain existence check rather than a DB-level unique constraint + ON
	// CONFLICT, unlike RecordPeerEdgeObservation below): a byte-identical retry of the same
	// collector report batch carries the same ReportBatchID, and if a row for
	// (node_id, report_batch_id) already exists, this retry already applied -- skip it
	// rather than inserting a duplicate.
	if in.ReportBatchID != nil {
		var exists bool
		if err := s.pool.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM node_health WHERE node_id = $1 AND report_batch_id = $2)
		`, in.NodeID, *in.ReportBatchID).Scan(&exists); err != nil {
			return fmt.Errorf("storage: check report_batch_id idempotency: %w", err)
		}
		if exists {
			return nil
		}
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO node_health (
			node_id, ts, reachable, probe_source, height, chain_tip_height, version,
			latency_ms, rxt_hashrate, c29_hashrate, sha3x_hashrate, peer_identity_updated_at,
			reported_by_collector, report_batch_id
		) VALUES ($1, now(), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, in.NodeID, in.Reachable, string(in.ProbeSource), in.Height, in.ChainTipHeight, in.Version,
		in.LatencyMS, in.RxtHashrate, in.C29Hashrate, in.Sha3xHashrate, in.PeerIdentityUpdatedAt,
		in.ReportedByCollector, in.ReportBatchID,
	)
	if err != nil {
		return fmt.Errorf("storage: record health check: %w", err)
	}
	return nil
}

// healthCheckSelectColumns is the column list (in scan order) shared by
// GetNodeHistory and GetRecentSuccessfulHealthChecks, so both queries stay
// byte-for-byte consistent with each other and with scanHealthCheckRows.
const healthCheckSelectColumns = `
	id, node_id, ts, reachable, probe_source, height, chain_tip_height, version, latency_ms,
	rxt_hashrate, c29_hashrate, sha3x_hashrate, peer_identity_updated_at
`

// scanHealthCheckRows scans a healthCheckSelectColumns-shaped rows result
// into a []HealthCheck. Shared by GetNodeHistory and
// GetRecentSuccessfulHealthChecks.
func scanHealthCheckRows(rows pgx.Rows) ([]HealthCheck, error) {
	checks := []HealthCheck{}
	for rows.Next() {
		var h HealthCheck
		if err := rows.Scan(&h.ID, &h.NodeID, &h.Timestamp, &h.Reachable, &h.ProbeSource, &h.Height, &h.ChainTipHeight,
			&h.Version, &h.LatencyMS, &h.RxtHashrate, &h.C29Hashrate, &h.Sha3xHashrate, &h.PeerIdentityUpdatedAt); err != nil {
			return nil, fmt.Errorf("storage: scan health check: %w", err)
		}
		checks = append(checks, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: scan health check rows: %w", err)
	}
	return checks, nil
}

func (s *pgStore) GetNodeHistory(ctx context.Context, nodeID uuid.UUID, limit int) ([]HealthCheck, error) {
	if limit <= 0 {
		limit = 20
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+healthCheckSelectColumns+`
		FROM node_health
		WHERE node_id = $1
		ORDER BY ts DESC
		LIMIT $2
	`, nodeID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get node history: %w", err)
	}
	defer rows.Close()

	checks, err := scanHealthCheckRows(rows)
	if err != nil {
		return nil, fmt.Errorf("storage: get node history: %w", err)
	}
	return checks, nil
}

// GetLatestHealthCheck implements Store -- see its doc comment on the Store interface for
// why this is scoped to a single probeSource, unlike GetNodeHistory.
func (s *pgStore) GetLatestHealthCheck(ctx context.Context, nodeID uuid.UUID, probeSource ProbeSource) (*HealthCheck, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+healthCheckSelectColumns+`
		FROM node_health
		WHERE node_id = $1 AND probe_source = $2
		ORDER BY ts DESC
		LIMIT 1
	`, nodeID, string(probeSource))
	if err != nil {
		return nil, fmt.Errorf("storage: get latest health check: %w", err)
	}
	defer rows.Close()

	checks, err := scanHealthCheckRows(rows)
	if err != nil {
		return nil, fmt.Errorf("storage: get latest health check: %w", err)
	}
	if len(checks) == 0 {
		return nil, nil
	}
	return &checks[0], nil
}

// GetNodeHistoryForNodes is the batch form of GetNodeHistory. It
// initializes an empty-slice map entry for every input nodeID up front
// (so a node with zero health checks still gets an empty-slice entry,
// never a missing key), then fills in rows from a single query: a
// ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY ts DESC) window,
// restricted to `node_id = ANY($1)`, capped to the first `limit` rows
// per partition — the same "one query, not one per ID" shape as
// ListNodeAddressesForNodes, generalized to a per-group LIMIT via a
// window function rather than a plain WHERE clause. An empty nodeIDs
// returns an empty map without querying at all.
func (s *pgStore) GetNodeHistoryForNodes(ctx context.Context, nodeIDs []uuid.UUID, limit int) (map[uuid.UUID][]HealthCheck, error) {
	if limit <= 0 {
		limit = 20
	}

	out := make(map[uuid.UUID][]HealthCheck, len(nodeIDs))
	for _, id := range nodeIDs {
		out[id] = []HealthCheck{}
	}
	if len(nodeIDs) == 0 {
		return out, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+healthCheckSelectColumns+`
		FROM (
			SELECT `+healthCheckSelectColumns+`,
				ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY ts DESC) AS rn
			FROM node_health
			WHERE node_id = ANY($1)
		) ranked
		WHERE rn <= $2
		ORDER BY node_id, ts DESC
	`, nodeIDs, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get node history for nodes: %w", err)
	}
	defer rows.Close()

	checks, err := scanHealthCheckRows(rows)
	if err != nil {
		return nil, fmt.Errorf("storage: get node history for nodes: %w", err)
	}
	for _, h := range checks {
		out[h.NodeID] = append(out[h.NodeID], h)
	}
	return out, nil
}

func (s *pgStore) GetRecentSuccessfulHealthChecks(ctx context.Context, nodeID uuid.UUID, limit int) ([]HealthCheck, error) {
	if limit <= 0 {
		limit = 20
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+healthCheckSelectColumns+`
		FROM node_health
		WHERE node_id = $1 AND reachable = true
		ORDER BY ts DESC
		LIMIT $2
	`, nodeID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get recent successful health checks: %w", err)
	}
	defer rows.Close()

	checks, err := scanHealthCheckRows(rows)
	if err != nil {
		return nil, fmt.Errorf("storage: get recent successful health checks: %w", err)
	}
	return checks, nil
}

func (s *pgStore) RecordPeerEdgeObservation(ctx context.Context, fromNodeID, toNodeID uuid.UUID, meta ...PeerEdgeReportMeta) error {
	var collectorName *string
	var batchID *uuid.UUID
	if len(meta) > 0 {
		if meta[0].ReportedByCollector != "" {
			collectorName = &meta[0].ReportedByCollector
		}
		batchID = meta[0].ReportBatchID
	}
	// ON CONFLICT DO NOTHING against the partial unique index on
	// (from_node_id, to_node_id, report_batch_id) WHERE report_batch_id IS NOT NULL (see
	// 0012_report_batch_idempotency.sql) makes a byte-identical retry of the same collector
	// report batch a safe, atomic no-op instead of a duplicate row (Fix 3) -- this only ever
	// applies when batchID is non-nil; every other caller (batchID == nil) inserts
	// unconditionally, exactly as before.
	_, err := s.pool.Exec(ctx, `
		INSERT INTO peer_edge_observations (from_node_id, to_node_id, observed_at, reported_by_collector, report_batch_id)
		VALUES ($1, $2, now(), $3, $4)
		ON CONFLICT (from_node_id, to_node_id, report_batch_id) WHERE report_batch_id IS NOT NULL DO NOTHING
	`, fromNodeID, toNodeID, collectorName, batchID)
	if err != nil {
		return fmt.Errorf("storage: record peer edge observation: %w", err)
	}
	return nil
}

func (s *pgStore) PruneOldPeerEdgeObservations(ctx context.Context, olderThan time.Time, batchSize int) (int64, error) {
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM peer_edge_observations
			WHERE id IN (
				SELECT id FROM peer_edge_observations
				WHERE observed_at < $1
				LIMIT $2
			)
		`, olderThan, batchSize)
		if err != nil {
			return total, fmt.Errorf("storage: prune old peer edge observations: %w", err)
		}
		deleted := tag.RowsAffected()
		total += deleted
		if deleted < int64(batchSize) {
			return total, nil
		}
	}
}

// scanPeerEdgeRows scans a *peer_edges-shaped* rows result into a
// []PeerEdge. Shared by ListTopology's capped and uncapped paths.
func scanPeerEdgeRows(rows pgx.Rows) ([]PeerEdge, error) {
	edges := []PeerEdge{}
	for rows.Next() {
		var e PeerEdge
		if err := rows.Scan(&e.ID, &e.FromNodeID, &e.ToNodeID, &e.FirstSeen, &e.LastSeen); err != nil {
			return nil, fmt.Errorf("storage: scan peer edge: %w", err)
		}
		edges = append(edges, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list topology edges: %w", err)
	}
	return edges, nil
}

// topNodeIDsByDegree ranks every node by total peer-degree — an
// undirected distinct-peer count across ALL peer_edge_observations, with
// no time-window filtering (adapted from TopPeeredNodes's degree CTE,
// minus its `since` filter, since ListTopology's contract is explicitly
// "no time filtering") — and returns the top maxNodes node IDs.
//
// Degree-0 nodes (no edges at all) are included, ordered after every
// nonzero-degree node, so a mostly-empty network still fills out
// maxNodes with something to show rather than an oddly small graph; ties
// (including the "all degree 0" case) are broken by address for
// determinism.
func topNodeIDsByDegree(ctx context.Context, pool *pgxpool.Pool, maxNodes int) ([]uuid.UUID, error) {
	rows, err := pool.Query(ctx, `
		WITH undirected AS (
			SELECT from_node_id AS node_id, to_node_id AS other_node_id
			FROM peer_edge_observations
			UNION ALL
			SELECT to_node_id AS node_id, from_node_id AS other_node_id
			FROM peer_edge_observations
		),
		degrees AS (
			SELECT node_id, count(DISTINCT other_node_id) AS degree
			FROM undirected
			GROUP BY node_id
		)
		SELECT n.id
		FROM nodes n
		LEFT JOIN degrees d ON d.node_id = n.id
		ORDER BY COALESCE(d.degree, 0) DESC, n.address
		LIMIT $1
	`, maxNodes)
	if err != nil {
		return nil, fmt.Errorf("storage: rank nodes by degree: %w", err)
	}
	defer rows.Close()

	ids := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("storage: scan ranked node id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: rank nodes by degree: %w", err)
	}
	return ids, nil
}

// ListTopology returns nodes and edges for the graph view. It queries the
// peer_edges VIEW (a rollup of peer_edge_observations), with no
// time-window filtering: every edge ever observed shows up as "current".
// This is intentional for now — there is no delete/edge-removal detection
// yet, so there is nothing more precise to filter by. Callers wanting a
// time-bounded view of connectivity (e.g. "who's well-connected in the
// last hour") should use TopPeeredNodes instead.
//
// When filter.MaxNodes == 0, behavior is byte-for-byte identical to the
// original, uncapped ListTopology: every node and every edge. When
// filter.MaxNodes > 0, the result is capped: only the top MaxNodes nodes
// by total peer-degree (see topNodeIDsByDegree) are returned, and edges
// are restricted to those where BOTH endpoints are in that capped set —
// so the returned graph never has an edge dangling to a node that isn't
// also present in the returned node list.
//
// filter.MaxEdges, if > 0, additionally caps the number of edges
// returned within that same MaxNodes > 0 branch (independent of
// MaxNodes — it can be set alone or combined with it). It has no effect
// when filter.MaxNodes <= 0 (the uncapped branch always returns every
// edge, matching MaxNodes's own all-or-nothing semantics there).
func (s *pgStore) ListTopology(ctx context.Context, filter TopologyFilter) ([]Node, []PeerEdge, error) {
	if filter.MaxNodes <= 0 {
		nodes, err := s.ListNodes(ctx, NodeFilter{})
		if err != nil {
			return nil, nil, err
		}

		rows, err := s.pool.Query(ctx, `
			SELECT id, from_node_id, to_node_id, first_seen, last_seen
			FROM peer_edges
			ORDER BY first_seen
		`)
		if err != nil {
			return nil, nil, fmt.Errorf("storage: list topology edges: %w", err)
		}
		defer rows.Close()

		edges, err := scanPeerEdgeRows(rows)
		if err != nil {
			return nil, nil, err
		}
		return nodes, edges, nil
	}

	nodeIDs, err := topNodeIDsByDegree(ctx, s.pool, filter.MaxNodes)
	if err != nil {
		return nil, nil, err
	}
	if len(nodeIDs) == 0 {
		return []Node{}, []PeerEdge{}, nil
	}

	nodeRows, err := s.pool.Query(ctx, `
		SELECT `+nodeColumns+`
		FROM nodes
		WHERE id = ANY($1)
		ORDER BY address
	`, nodeIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("storage: list capped topology nodes: %w", err)
	}
	defer nodeRows.Close()

	nodes := []Node{}
	for nodeRows.Next() {
		n, err := scanNode(nodeRows)
		if err != nil {
			return nil, nil, fmt.Errorf("storage: scan node: %w", err)
		}
		nodes = append(nodes, n)
	}
	if err := nodeRows.Err(); err != nil {
		return nil, nil, fmt.Errorf("storage: list capped topology nodes: %w", err)
	}

	// filter.MaxEdges, when > 0, adds a LIMIT here. ORDER BY first_seen
	// (already in place above for determinism) means a MaxEdges-truncated
	// result is a non-exhaustive sample of the real edges between the
	// capped node set, not necessarily "the N most significant edges" by
	// any topological measure — this is an intentional, accepted
	// data-volume/response-size tradeoff (not a correctness bug),
	// matching the same tradeoff already accepted for MaxNodes above.
	edgeQuery := `
		SELECT id, from_node_id, to_node_id, first_seen, last_seen
		FROM peer_edges
		WHERE from_node_id = ANY($1) AND to_node_id = ANY($1)
		ORDER BY first_seen
	`
	args := []any{nodeIDs}
	if filter.MaxEdges > 0 {
		edgeQuery += `LIMIT $2`
		args = append(args, filter.MaxEdges)
	}
	edgeRows, err := s.pool.Query(ctx, edgeQuery, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("storage: list capped topology edges: %w", err)
	}
	defer edgeRows.Close()

	edges, err := scanPeerEdgeRows(edgeRows)
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

// TopPeeredNodes computes, per node, the count of distinct other nodes it
// has an edge to or from (observed at or after since), and returns the
// top `limit` nodes ordered by that count descending. It works by
// unioning (from_node_id, to_node_id) and (to_node_id, from_node_id) pairs
// from peer_edge_observations into a single (node_id, other_node_id)
// relation, then grouping by node_id and counting DISTINCT other_node_id
// — this naturally treats a node's "peer count" as undirected even
// though each individual edge observation is directed. InDegree/OutDegree
// are also computed (distinct predecessors/successors respectively) for
// callers that want the directed breakdown too.
//
// OnionPeerCount/ClearnetPeerCount further break the undirected peer set
// down by what's known about each peer's OWN addresses (via
// node_addresses, not the ranked node's addresses): OnionPeerCount is how
// many distinct peers have at least one node_addresses row that looks
// like a `.onion` address, and ClearnetPeerCount is how many distinct
// peers have at least one node_addresses row that parses as an IPv4 or
// IPv6 address. A peer with both a known onion address and a known
// clearnet address counts in BOTH numbers — which of a peer's addresses
// was actually used for a given edge observation isn't tracked, only
// that the two nodes are known peers, so peers are classified by their
// overall known capabilities, mirroring
// PublicNode.HasOnion/HasIPv4/HasIPv6 in internal/api/privacy.go (that
// classification is intentionally re-implemented here in SQL rather than
// imported, since internal/storage must not depend on internal/api).
//
// LiveDegree/LiveInDegree/LiveOutDegree/LiveOnionPeerCount/
// LiveClearnetPeerCount mirror the five fields above exactly, but each
// additionally requires the peer node in question to have a non-null
// public_key in the nodes table — i.e. to have actually been confirmed
// by a successful probe, rather than merely gossiped about by some
// other peer's GetPeers response. Unconfirmed "ghost" peer entries are a
// known issue with Tari's gossip protocol propagating stale/dead
// addresses (a real production node was observed with 539 total peers
// but only 61 confirmed), so these Live* counts give a more meaningful
// picture of a node's actual live connectivity alongside the raw totals.
func (s *pgStore) TopPeeredNodes(ctx context.Context, since time.Time, limit int) ([]NodeDegree, error) {
	if limit <= 0 {
		limit = 20
	}

	rows, err := s.pool.Query(ctx, `
		WITH undirected AS (
			SELECT from_node_id AS node_id, to_node_id AS other_node_id
			FROM peer_edge_observations
			WHERE observed_at >= $1
			UNION ALL
			SELECT to_node_id AS node_id, from_node_id AS other_node_id
			FROM peer_edge_observations
			WHERE observed_at >= $1
		),
		degrees AS (
			SELECT node_id, count(DISTINCT other_node_id) AS degree
			FROM undirected
			GROUP BY node_id
		),
		out_degrees AS (
			SELECT from_node_id AS node_id, count(DISTINCT to_node_id) AS out_degree
			FROM peer_edge_observations
			WHERE observed_at >= $1
			GROUP BY from_node_id
		),
		in_degrees AS (
			SELECT to_node_id AS node_id, count(DISTINCT from_node_id) AS in_degree
			FROM peer_edge_observations
			WHERE observed_at >= $1
			GROUP BY to_node_id
		),
		onion_peer_counts AS (
			SELECT u.node_id, count(DISTINCT u.other_node_id) AS onion_peer_count
			FROM undirected u
			WHERE EXISTS (
				SELECT 1 FROM node_addresses na
				WHERE na.node_id = u.other_node_id
				  AND na.address ILIKE '%.onion%'
			)
			GROUP BY u.node_id
		),
		clearnet_peer_counts AS (
			SELECT u.node_id, count(DISTINCT u.other_node_id) AS clearnet_peer_count
			FROM undirected u
			WHERE EXISTS (
				SELECT 1 FROM node_addresses na
				WHERE na.node_id = u.other_node_id
				  AND na.address NOT ILIKE '%.onion%'
				  AND (
					-- host:port with an IPv4 dotted-quad host.
					na.address ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]+$'
					-- [host]:port with a bracketed IPv6 host (the
					-- textual form net.JoinHostPort/net.SplitHostPort
					-- use, matching classifyAddress's Go-side handling).
					OR na.address ~ '^\[[0-9a-fA-F:]+\]:[0-9]+$'
				  )
			)
			GROUP BY u.node_id
		),
		live_degrees AS (
			SELECT u.node_id, count(DISTINCT u.other_node_id) AS live_degree
			FROM undirected u
			WHERE EXISTS (
				SELECT 1 FROM nodes n2
				WHERE n2.id = u.other_node_id AND n2.public_key IS NOT NULL
			)
			GROUP BY u.node_id
		),
		live_in_degrees AS (
			SELECT peo.to_node_id AS node_id, count(DISTINCT peo.from_node_id) AS live_in_degree
			FROM peer_edge_observations peo
			WHERE peo.observed_at >= $1
			  AND EXISTS (
				SELECT 1 FROM nodes n2
				WHERE n2.id = peo.from_node_id AND n2.public_key IS NOT NULL
			  )
			GROUP BY peo.to_node_id
		),
		live_out_degrees AS (
			SELECT peo.from_node_id AS node_id, count(DISTINCT peo.to_node_id) AS live_out_degree
			FROM peer_edge_observations peo
			WHERE peo.observed_at >= $1
			  AND EXISTS (
				SELECT 1 FROM nodes n2
				WHERE n2.id = peo.to_node_id AND n2.public_key IS NOT NULL
			  )
			GROUP BY peo.from_node_id
		),
		live_onion_peer_counts AS (
			SELECT u.node_id, count(DISTINCT u.other_node_id) AS live_onion_peer_count
			FROM undirected u
			WHERE EXISTS (
				SELECT 1 FROM node_addresses na
				WHERE na.node_id = u.other_node_id
				  AND na.address ILIKE '%.onion%'
			)
			AND EXISTS (
				SELECT 1 FROM nodes n2
				WHERE n2.id = u.other_node_id AND n2.public_key IS NOT NULL
			)
			GROUP BY u.node_id
		),
		live_clearnet_peer_counts AS (
			SELECT u.node_id, count(DISTINCT u.other_node_id) AS live_clearnet_peer_count
			FROM undirected u
			WHERE EXISTS (
				SELECT 1 FROM node_addresses na
				WHERE na.node_id = u.other_node_id
				  AND na.address NOT ILIKE '%.onion%'
				  AND (
					-- host:port with an IPv4 dotted-quad host.
					na.address ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]+$'
					-- [host]:port with a bracketed IPv6 host (the
					-- textual form net.JoinHostPort/net.SplitHostPort
					-- use, matching classifyAddress's Go-side handling).
					OR na.address ~ '^\[[0-9a-fA-F:]+\]:[0-9]+$'
				  )
			)
			AND EXISTS (
				SELECT 1 FROM nodes n2
				WHERE n2.id = u.other_node_id AND n2.public_key IS NOT NULL
			)
			GROUP BY u.node_id
		)
		SELECT n.id, n.address, d.degree,
			COALESCE(ind.in_degree, 0), COALESCE(outd.out_degree, 0),
			COALESCE(opc.onion_peer_count, 0), COALESCE(cpc.clearnet_peer_count, 0),
			COALESCE(ld.live_degree, 0), COALESCE(lind.live_in_degree, 0), COALESCE(loutd.live_out_degree, 0),
			COALESCE(lopc.live_onion_peer_count, 0), COALESCE(lcpc.live_clearnet_peer_count, 0)
		FROM degrees d
		JOIN nodes n ON n.id = d.node_id
		LEFT JOIN in_degrees ind ON ind.node_id = d.node_id
		LEFT JOIN out_degrees outd ON outd.node_id = d.node_id
		LEFT JOIN onion_peer_counts opc ON opc.node_id = d.node_id
		LEFT JOIN clearnet_peer_counts cpc ON cpc.node_id = d.node_id
		LEFT JOIN live_degrees ld ON ld.node_id = d.node_id
		LEFT JOIN live_in_degrees lind ON lind.node_id = d.node_id
		LEFT JOIN live_out_degrees loutd ON loutd.node_id = d.node_id
		LEFT JOIN live_onion_peer_counts lopc ON lopc.node_id = d.node_id
		LEFT JOIN live_clearnet_peer_counts lcpc ON lcpc.node_id = d.node_id
		ORDER BY d.degree DESC
		LIMIT $2
	`, since, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: top peered nodes: %w", err)
	}
	defer rows.Close()

	out := []NodeDegree{}
	for rows.Next() {
		var nd NodeDegree
		if err := rows.Scan(
			&nd.NodeID, &nd.Address, &nd.Degree, &nd.InDegree, &nd.OutDegree,
			&nd.OnionPeerCount, &nd.ClearnetPeerCount,
			&nd.LiveDegree, &nd.LiveInDegree, &nd.LiveOutDegree,
			&nd.LiveOnionPeerCount, &nd.LiveClearnetPeerCount,
		); err != nil {
			return nil, fmt.Errorf("storage: scan node degree: %w", err)
		}
		out = append(out, nd)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: top peered nodes: %w", err)
	}
	return out, nil
}

// ListNodeEdges returns every peer_edges row (the peer_edge_observations
// rollup view described in ListTopology's doc comment) where nodeID is
// either the from or to side, newest first by last_seen, capped at limit
// (0 or negative defaults to 50).
func (s *pgStore) ListNodeEdges(ctx context.Context, nodeID uuid.UUID, limit int) ([]PeerEdge, error) {
	if limit <= 0 {
		limit = 50
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, from_node_id, to_node_id, first_seen, last_seen
		FROM peer_edges
		WHERE from_node_id = $1 OR to_node_id = $1
		ORDER BY last_seen DESC
		LIMIT $2
	`, nodeID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list node edges: %w", err)
	}
	defer rows.Close()

	edges := []PeerEdge{}
	for rows.Next() {
		var e PeerEdge
		if err := rows.Scan(&e.ID, &e.FromNodeID, &e.ToNodeID, &e.FirstSeen, &e.LastSeen); err != nil {
			return nil, fmt.Errorf("storage: scan node edge: %w", err)
		}
		edges = append(edges, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list node edges: %w", err)
	}
	return edges, nil
}

// NetworkHeight returns the most common height value across the most
// recent health check per node within the last 24h (mode of the
// latest-per-node heights), and the number of nodes that value was
// derived from. It first picks each node's latest node_health row —
// restricted to rows with ts > now() - interval '24 hours', the same
// window as dashboardReachableWindow in internal/web/web.go, kept in
// sync for consistency rather than inventing a second window — via
// DISTINCT ON (node_id) ... ORDER BY node_id, ts DESC, filters out rows
// with a NULL height, then groups the remaining heights and returns the
// one with the highest count. The time bound also lets Postgres/
// TimescaleDB exclude chunks/rows outside the window instead of
// deduplicating across the entire table history (node_health is a
// hypertable; without a ts filter here, DISTINCT ON forces a full
// Merge-Append-and-dedupe across every chunk, since chunk exclusion is
// impossible without one). Returns (nil, 0, nil) if no health checks
// with a non-nil height exist within that window — deliberately not
// falling back to an unbounded query if the window is empty (e.g. during
// a collector outage), since that would reintroduce the slow full-table
// scan exactly when it's least expected, and "unavailable" is the
// correct signal to give callers in that case anyway (a height last
// reported weeks/months ago shouldn't count as the current network
// height).
func (s *pgStore) NetworkHeight(ctx context.Context) (*int64, int, error) {
	var height int64
	var count int
	err := s.pool.QueryRow(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (node_id) node_id, height
			FROM node_health
			WHERE ts > now() - interval '24 hours'
			ORDER BY node_id, ts DESC
		)
		SELECT height, count(*) AS node_count
		FROM latest
		WHERE height IS NOT NULL
		GROUP BY height
		ORDER BY node_count DESC
		LIMIT 1
	`).Scan(&height, &count)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("storage: network height: %w", err)
	}
	return &height, count, nil
}

// ListSeedCandidates returns nodes that are BOTH opted-in
// (discovery_source IN ('registry_submitted', 'both')) AND have at least
// one reachable=true node_health row at or after (now() - since). This
// is a single query, not N+1: it filters nodes by discovery_source and
// a non-null public_key, gates on a recency-filtered EXISTS against
// node_health (passing a computed time.Time cutoff, the same
// `time.Now().Add(-since)` convention TopPeeredNodes already uses for
// its own `since` parameter, rather than a raw interval), INNER JOINs
// node_addresses (a confirmed node — public_key IS NOT NULL — always
// has at least one node_addresses row, since every path that sets
// public_key also calls ensureNodeAddress), and aggregates every known
// address per node with array_agg + GROUP BY, ordered by node id for
// stable output. Nodes with a NULL public_key are excluded entirely: a
// peer_seeds line requires a real pubkey, and a placeholder node
// discovered by address alone can't produce one.
func (s *pgStore) ListSeedCandidates(ctx context.Context, since time.Duration) ([]SeedCandidate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT n.id, n.public_key, n.label, n.tags,
			array_agg(na.address ORDER BY na.first_seen) AS addresses
		FROM nodes n
		JOIN node_addresses na ON na.node_id = n.id
		WHERE n.discovery_source IN ('registry_submitted', 'both')
		  AND n.public_key IS NOT NULL
		  AND EXISTS (
		      SELECT 1 FROM node_health h
		      WHERE h.node_id = n.id AND h.reachable AND h.ts >= $1
		  )
		GROUP BY n.id, n.public_key, n.label, n.tags
		ORDER BY n.id
	`, time.Now().Add(-since))
	if err != nil {
		return nil, fmt.Errorf("storage: list seed candidates: %w", err)
	}
	defer rows.Close()

	out := []SeedCandidate{}
	for rows.Next() {
		var c SeedCandidate
		var tagsOut []byte
		if err := rows.Scan(&c.NodeID, &c.PublicKey, &c.Label, &tagsOut, &c.Addresses); err != nil {
			return nil, fmt.Errorf("storage: scan seed candidate: %w", err)
		}
		if len(tagsOut) > 0 {
			if err := json.Unmarshal(tagsOut, &c.Tags); err != nil {
				return nil, fmt.Errorf("storage: unmarshal seed candidate tags: %w", err)
			}
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list seed candidates: %w", err)
	}
	return out, nil
}

// pendingSubmissionColumns is the column list, in order, matching
// scanPendingSubmission's Scan calls.
const pendingSubmissionColumns = "id, address, label, owner_tag, status, submitted_at, reviewed_at, rejection_reason, promoted_node_id, probe_attempted_at, probe_reachable"

// scanPendingSubmission scans one pendingSubmissionColumns-shaped row into
// a PendingSubmission.
func scanPendingSubmission(row pgx.Row) (PendingSubmission, error) {
	var ps PendingSubmission
	if err := row.Scan(
		&ps.ID, &ps.Address, &ps.Label, &ps.OwnerTag, &ps.Status,
		&ps.SubmittedAt, &ps.ReviewedAt, &ps.RejectionReason, &ps.PromotedNodeID,
		&ps.ProbeAttemptedAt, &ps.ProbeReachable,
	); err != nil {
		return PendingSubmission{}, err
	}
	return ps, nil
}

// IsAddressPubliclyOptedIn reports whether address already belongs to a
// node whose discovery_source is registry_submitted or both. It joins
// node_addresses to nodes rather than checking nodes.address directly, so
// it also catches addresses recorded as a secondary node_addresses row
// (see UpsertConfirmedNode's case (b): a node can have multiple
// simultaneously-valid addresses).
func (s *pgStore) IsAddressPubliclyOptedIn(ctx context.Context, address string) (bool, error) {
	var optedIn bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM node_addresses na
			JOIN nodes n ON n.id = na.node_id
			WHERE na.address = $1
			  AND n.discovery_source IN ('registry_submitted', 'both')
		)
	`, address).Scan(&optedIn)
	if err != nil {
		return false, fmt.Errorf("storage: is address publicly opted in: %w", err)
	}
	return optedIn, nil
}

// FindNodeByHost implements Store -- see its doc comment on the Store interface. Matches
// against the host portion of node_addresses.address (falling back to nodes.address for
// rows that predate node_addresses being consistently maintained, same convention as
// UpsertDiscoveredNode/SetNodeWalletHTTPPortByAddress), using starts_with's exact-literal
// prefix match rather than a regex -- host is compared against BOTH the plain "host:"
// prefix (IPv4/onion) and the bracketed "[host]:" prefix (IPv6, matching net.JoinHostPort's
// textual form -- see classifyAddress's Go-side handling in internal/api/privacy.go for the
// same convention) -- so no regex-metacharacter escaping of a caller-supplied host is ever
// needed. ORDER BY last_seen DESC + LIMIT 1 deterministically picks the most-recently-seen
// match in the (rare) case more than one node has an address with this host.
func (s *pgStore) FindNodeByHost(ctx context.Context, host string) (Node, bool, error) {
	if host == "" {
		return Node{}, false, fmt.Errorf("storage: host is required")
	}

	plainPrefix := host + ":"
	bracketedPrefix := "[" + host + "]:"

	row := s.pool.QueryRow(ctx, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE id = (
			SELECT n.id FROM nodes n
			LEFT JOIN node_addresses na ON na.node_id = n.id
			WHERE starts_with(COALESCE(na.address, n.address), $1)
			   OR starts_with(COALESCE(na.address, n.address), $2)
			ORDER BY n.last_seen DESC
			LIMIT 1
		)
	`, plainPrefix, bracketedPrefix)
	n, err := scanNode(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Node{}, false, nil
		}
		return Node{}, false, fmt.Errorf("storage: find node by host: %w", err)
	}
	return n, true, nil
}

// CreatePendingSubmission records a new public node-submission for
// review. If a PENDING submission for this exact address already exists,
// this UPDATEs that row's label/owner_tag and bumps its submitted_at
// instead of inserting a duplicate. This "update in place" behavior
// (rather than rejecting the second submission as a duplicate) is
// deliberate: it keeps the API idempotent-ish for a legitimate
// re-submitter who's still waiting on review (e.g. they made a typo in
// the label and just want to fix it), and the partial unique index on
// (address) WHERE status = 'pending' already guarantees no two PENDING
// rows can exist for the same address at the database level — so the
// application-level path has to handle the "already pending" case
// cleanly one way or another, rather than surfacing a raw constraint
// violation to the caller.
func (s *pgStore) CreatePendingSubmission(ctx context.Context, address string, label, ownerTag *string) (PendingSubmission, error) {
	if address == "" {
		return PendingSubmission{}, fmt.Errorf("storage: address is required")
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO pending_submissions (address, label, owner_tag, status, submitted_at)
		VALUES ($1, $2, $3, 'pending', now())
		ON CONFLICT (address) WHERE status = 'pending'
		DO UPDATE SET label = $2, owner_tag = $3, submitted_at = now()
		RETURNING `+pendingSubmissionColumns, address, label, ownerTag)
	ps, err := scanPendingSubmission(row)
	if err != nil {
		return PendingSubmission{}, fmt.Errorf("storage: create pending submission: %w", err)
	}
	return ps, nil
}

// ListPendingSubmissions returns submissions with the given exact status,
// newest-submitted first. An empty status defaults to "pending".
func (s *pgStore) ListPendingSubmissions(ctx context.Context, status string) ([]PendingSubmission, error) {
	if status == "" {
		status = SubmissionStatusPending
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+pendingSubmissionColumns+`
		FROM pending_submissions
		WHERE status = $1
		ORDER BY submitted_at DESC
	`, status)
	if err != nil {
		return nil, fmt.Errorf("storage: list pending submissions: %w", err)
	}
	defer rows.Close()

	submissions := []PendingSubmission{}
	for rows.Next() {
		ps, err := scanPendingSubmission(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan pending submission: %w", err)
		}
		submissions = append(submissions, ps)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list pending submissions: %w", err)
	}
	return submissions, nil
}

// GetPendingSubmission returns a single submission by ID, or ErrNotFound
// if no such submission exists.
func (s *pgStore) GetPendingSubmission(ctx context.Context, id uuid.UUID) (PendingSubmission, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+pendingSubmissionColumns+` FROM pending_submissions WHERE id = $1`, id)
	ps, err := scanPendingSubmission(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PendingSubmission{}, ErrNotFound
		}
		return PendingSubmission{}, fmt.Errorf("storage: get pending submission: %w", err)
	}
	return ps, nil
}

// ApprovePendingSubmission marks submission id as approved, setting
// reviewed_at and promoted_node_id. It errors if the submission is not
// currently "pending" — the WHERE status = 'pending' clause means the
// UPDATE affects zero rows in that case, which this method detects via
// RowsAffected and reports as an error rather than silently succeeding.
func (s *pgStore) ApprovePendingSubmission(ctx context.Context, id uuid.UUID, promotedNodeID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE pending_submissions SET
			status = 'approved',
			reviewed_at = now(),
			promoted_node_id = $2
		WHERE id = $1 AND status = 'pending'
	`, id, promotedNodeID)
	if err != nil {
		return fmt.Errorf("storage: approve pending submission: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetPendingSubmission(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage: submission %s is not pending", id)
	}
	return nil
}

// RecordSubmissionProbeResult records the outcome of a best-effort
// connectivity probe run against a still-pending submission at creation
// time. Unlike Approve/RejectPendingSubmission, a plain `WHERE id = $1`
// update with no status guard and no error on zero rows affected is
// deliberate here: by the time the async probe finishes, the submission
// may have already been approved or rejected by a human reviewer — that's
// an acceptable, harmless race (the probe result is purely informational
// for the reviewer while the row was still pending), not something the
// caller needs to know about or handle.
func (s *pgStore) RecordSubmissionProbeResult(ctx context.Context, id uuid.UUID, reachable bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE pending_submissions SET
			probe_attempted_at = now(),
			probe_reachable = $2
		WHERE id = $1
	`, id, reachable)
	if err != nil {
		return fmt.Errorf("storage: record submission probe result: %w", err)
	}
	return nil
}

// CountPendingSubmissions returns the number of submissions currently in
// the 'pending' state.
func (s *pgStore) CountPendingSubmissions(ctx context.Context) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM pending_submissions WHERE status = 'pending'`).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("storage: count pending submissions: %w", err)
	}
	return count, nil
}

// RejectPendingSubmission marks submission id as rejected, setting
// reviewed_at and rejection_reason. Same "must currently be pending"
// guard as ApprovePendingSubmission.
func (s *pgStore) RejectPendingSubmission(ctx context.Context, id uuid.UUID, reason *string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE pending_submissions SET
			status = 'rejected',
			reviewed_at = now(),
			rejection_reason = $2
		WHERE id = $1 AND status = 'pending'
	`, id, reason)
	if err != nil {
		return fmt.Errorf("storage: reject pending submission: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetPendingSubmission(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage: submission %s is not pending", id)
	}
	return nil
}

// GetGeoIPCache returns the currently-cached geoip_cache row for every ip
// in ips that has one, keyed by ip. See the Store interface's doc
// comment for the missing-key-means-never-looked-up contract.
func (s *pgStore) GetGeoIPCache(ctx context.Context, ips []string) (map[string]GeoIPEntry, error) {
	out := make(map[string]GeoIPEntry, len(ips))
	if len(ips) == 0 {
		return out, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT host(ip), latitude, longitude, city, country, looked_up_at, lookup_failed
		FROM geoip_cache
		WHERE ip = ANY($1::inet[])
	`, ips)
	if err != nil {
		return nil, fmt.Errorf("storage: get geoip cache: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var e GeoIPEntry
		var lat, lon *float64
		var city, country *string
		if err := rows.Scan(&e.IP, &lat, &lon, &city, &country, &e.LookedUpAt, &e.LookupFailed); err != nil {
			return nil, fmt.Errorf("storage: scan geoip cache row: %w", err)
		}
		if lat != nil {
			e.Latitude = *lat
		}
		if lon != nil {
			e.Longitude = *lon
		}
		if city != nil {
			e.City = *city
		}
		if country != nil {
			e.Country = *country
		}
		out[e.IP] = e
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: get geoip cache: %w", err)
	}
	return out, nil
}

// UpsertGeoIPCache inserts or updates one geoip_cache row per entry in
// entries, unconditionally overwriting every column on conflict (see
// the Store interface's doc comment for why there is no merge
// semantics here). Each entry is applied as its own statement rather
// than a single multi-row INSERT -- entries is expected to stay small
// (bounded by ip-api.com's own 100-IPs-per-batch-call limit, see
// internal/geoip), so the extra round trips are not a real concern for
// this spike, and this keeps the SQL simple.
func (s *pgStore) UpsertGeoIPCache(ctx context.Context, entries []GeoIPEntry) error {
	for _, e := range entries {
		if e.IP == "" {
			return fmt.Errorf("storage: geoip cache entry ip is required")
		}
		_, err := s.pool.Exec(ctx, `
			INSERT INTO geoip_cache (ip, latitude, longitude, city, country, looked_up_at, lookup_failed)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (ip) DO UPDATE SET
				latitude = $2,
				longitude = $3,
				city = $4,
				country = $5,
				looked_up_at = $6,
				lookup_failed = $7
		`, e.IP, e.Latitude, e.Longitude, e.City, e.Country, e.LookedUpAt, e.LookupFailed)
		if err != nil {
			return fmt.Errorf("storage: upsert geoip cache entry %s: %w", e.IP, err)
		}
	}
	return nil
}

// SetNodeWalletHTTPPort implements Store -- see its doc comment on the Store interface for
// the hard safety rule this is one half of enforcing.
func (s *pgStore) SetNodeWalletHTTPPort(ctx context.Context, id uuid.UUID, port *int) error {
	if _, err := s.pool.Exec(ctx, `UPDATE nodes SET wallet_http_port = $1 WHERE id = $2`, port, id); err != nil {
		return fmt.Errorf("storage: set node wallet_http_port: %w", err)
	}
	return nil
}

// SetNodeWalletHTTPPortByAddress implements Store -- see its doc comment on the Store
// interface. Mirrors UpsertDiscoveredNode's node-by-address lookup (node_addresses first,
// falling back to nodes.address for rows that predate node_addresses being consistently
// maintained) so it resolves the same node UpsertDiscoveredNode itself would for the same
// address.
func (s *pgStore) SetNodeWalletHTTPPortByAddress(ctx context.Context, address string, port int) (bool, error) {
	if address == "" {
		return false, fmt.Errorf("storage: address is required")
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET wallet_http_port = $2
		WHERE id = COALESCE(
			(SELECT node_id FROM node_addresses WHERE address = $1),
			(SELECT id FROM nodes WHERE address = $1 LIMIT 1)
		)
	`, address, port)
	if err != nil {
		return false, fmt.Errorf("storage: set node wallet_http_port by address: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// WalletHTTPUptime implements Store -- see its doc comment on the Store interface for why
// this is a from-scratch computation (no pre-existing "uptime%" concept anywhere else in
// this codebase) and why it mirrors NetworkHeight's 24h-window/nil-on-no-data convention.
// since is converted to an absolute cutoff (time.Now().Add(-since)) and passed as a
// parameter, mirroring ListSeedCandidates' own since-handling, rather than interpolating a
// raw SQL interval literal.
func (s *pgStore) WalletHTTPUptime(ctx context.Context, nodeID uuid.UUID, since time.Duration) (*float64, int, error) {
	cutoff := time.Now().Add(-since)

	var total int
	var reachableCount int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE reachable)
		FROM node_health
		WHERE node_id = $1 AND probe_source = 'wallet_http' AND ts >= $2
	`, nodeID, cutoff).Scan(&total, &reachableCount)
	if err != nil {
		return nil, 0, fmt.Errorf("storage: wallet_http uptime: %w", err)
	}
	if total == 0 {
		return nil, 0, nil
	}
	uptime := float64(reachableCount) / float64(total)
	return &uptime, total, nil
}

// pendingWalletSubmissionColumns is the column list, in order, matching
// scanPendingWalletSubmission's Scan calls.
const pendingWalletSubmissionColumns = "id, host, wallet_http_port, status, submitted_at, reviewed_at, rejection_reason, promoted_node_id, probe_attempted_at, probe_reachable, probe_succeeded, probe_checked_at, probe_is_synced, probe_height"

// scanPendingWalletSubmission scans one pendingWalletSubmissionColumns-shaped row into a
// PendingWalletSubmission.
func scanPendingWalletSubmission(row pgx.Row) (PendingWalletSubmission, error) {
	var ps PendingWalletSubmission
	if err := row.Scan(
		&ps.ID, &ps.Host, &ps.WalletHTTPPort, &ps.Status,
		&ps.SubmittedAt, &ps.ReviewedAt, &ps.RejectionReason, &ps.PromotedNodeID,
		&ps.ProbeAttemptedAt, &ps.ProbeReachable,
		&ps.ProbeSucceeded, &ps.ProbeCheckedAt, &ps.ProbeIsSynced, &ps.ProbeHeight,
	); err != nil {
		return PendingWalletSubmission{}, err
	}
	return ps, nil
}

// CreatePendingWalletSubmission implements Store -- see its doc comment on the Store
// interface. Mirrors CreatePendingSubmission's "update in place if a pending row for this
// key already exists" shape exactly, just keyed on host instead of address.
func (s *pgStore) CreatePendingWalletSubmission(ctx context.Context, host string, walletHTTPPort int) (PendingWalletSubmission, error) {
	if host == "" {
		return PendingWalletSubmission{}, fmt.Errorf("storage: host is required")
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO pending_wallet_submissions (host, wallet_http_port, status, submitted_at)
		VALUES ($1, $2, 'pending', now())
		ON CONFLICT (host) WHERE status = 'pending'
		DO UPDATE SET wallet_http_port = $2, submitted_at = now()
		RETURNING `+pendingWalletSubmissionColumns, host, walletHTTPPort)
	ps, err := scanPendingWalletSubmission(row)
	if err != nil {
		return PendingWalletSubmission{}, fmt.Errorf("storage: create pending wallet submission: %w", err)
	}
	return ps, nil
}

// ListPendingWalletSubmissions implements Store -- mirrors ListPendingSubmissions exactly.
func (s *pgStore) ListPendingWalletSubmissions(ctx context.Context, status string) ([]PendingWalletSubmission, error) {
	if status == "" {
		status = SubmissionStatusPending
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+pendingWalletSubmissionColumns+`
		FROM pending_wallet_submissions
		WHERE status = $1
		ORDER BY submitted_at DESC
	`, status)
	if err != nil {
		return nil, fmt.Errorf("storage: list pending wallet submissions: %w", err)
	}
	defer rows.Close()

	submissions := []PendingWalletSubmission{}
	for rows.Next() {
		ps, err := scanPendingWalletSubmission(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan pending wallet submission: %w", err)
		}
		submissions = append(submissions, ps)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list pending wallet submissions: %w", err)
	}
	return submissions, nil
}

// GetPendingWalletSubmission implements Store -- mirrors GetPendingSubmission exactly.
func (s *pgStore) GetPendingWalletSubmission(ctx context.Context, id uuid.UUID) (PendingWalletSubmission, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+pendingWalletSubmissionColumns+` FROM pending_wallet_submissions WHERE id = $1`, id)
	ps, err := scanPendingWalletSubmission(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PendingWalletSubmission{}, ErrNotFound
		}
		return PendingWalletSubmission{}, fmt.Errorf("storage: get pending wallet submission: %w", err)
	}
	return ps, nil
}

// RecordWalletSubmissionProbeResult implements Store -- mirrors RecordSubmissionProbeResult
// exactly (see its doc comment for the "no status guard, harmless race" rationale).
func (s *pgStore) RecordWalletSubmissionProbeResult(ctx context.Context, id uuid.UUID, reachable bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE pending_wallet_submissions SET
			probe_attempted_at = now(),
			probe_reachable = $2
		WHERE id = $1
	`, id, reachable)
	if err != nil {
		return fmt.Errorf("storage: record wallet submission probe result: %w", err)
	}
	return nil
}

// ApprovePendingWalletSubmission implements Store -- see its doc comment on the Store
// interface. Same "WHERE status = 'pending'" RowsAffected guard as ApprovePendingSubmission.
func (s *pgStore) ApprovePendingWalletSubmission(ctx context.Context, id uuid.UUID, promotedNodeID uuid.UUID, outcome WalletProbeOutcome) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE pending_wallet_submissions SET
			status = 'approved',
			reviewed_at = now(),
			promoted_node_id = $2,
			probe_succeeded = true,
			probe_checked_at = now(),
			probe_is_synced = $3,
			probe_height = $4
		WHERE id = $1 AND status = 'pending'
	`, id, promotedNodeID, outcome.IsSynced, outcome.Height)
	if err != nil {
		return fmt.Errorf("storage: approve pending wallet submission: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetPendingWalletSubmission(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage: wallet submission %s is not pending", id)
	}
	return nil
}

// RejectPendingWalletSubmission implements Store -- mirrors RejectPendingSubmission's guard
// exactly.
func (s *pgStore) RejectPendingWalletSubmission(ctx context.Context, id uuid.UUID, reason *string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE pending_wallet_submissions SET
			status = 'rejected',
			reviewed_at = now(),
			rejection_reason = $2
		WHERE id = $1 AND status = 'pending'
	`, id, reason)
	if err != nil {
		return fmt.Errorf("storage: reject pending wallet submission: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetPendingWalletSubmission(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage: wallet submission %s is not pending", id)
	}
	return nil
}
