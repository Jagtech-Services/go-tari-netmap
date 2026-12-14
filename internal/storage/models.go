package storage

import (
	"time"

	"github.com/google/uuid"
)

// DiscoverySource identifies how a node entered the topology: discovered by
// walking the peer graph, submitted via the public registry API, or both
// (a node originally seen one way that was later also seen the other way).
type DiscoverySource string

const (
	DiscoverySourceP2P      DiscoverySource = "p2p_discovered"
	DiscoverySourceRegistry DiscoverySource = "registry_submitted"
	DiscoverySourceBoth     DiscoverySource = "both"
)

// ProbeSource identifies which transport a health check was collected
// over: the Tari base node's gRPC BaseNode service, or a direct
// Tari comms/RPC-over-P2P probe (go-tari-lib/p2p). A node can be probed
// via either or both, independently, so each recorded HealthCheck carries
// its own ProbeSource rather than this being a property of the node.
type ProbeSource string

const (
	ProbeSourceGRPC ProbeSource = "grpc"
	ProbeSourceP2P  ProbeSource = "p2p"

	// ProbeSourceWalletHTTP identifies a health check collected by calling a node's
	// wallet-sync HTTP service (minotari_node's [base_node.http_wallet_query_service]) --
	// specifically, and ONLY, its /get_tip_info endpoint. See storage.Node.WalletHTTPPort's
	// doc comment for the full feature/safety-rule context.
	ProbeSourceWalletHTTP ProbeSource = "wallet_http"
)

// Node is a Tari node known to netmap. Address is the node's first-known
// (primary) address, kept populated for backward compatibility with
// existing code paths, but it is no longer the unique key for node
// identity — see PublicKey and NodeAddress. A Node with a nil PublicKey is
// a placeholder: it was discovered by address alone (e.g. via a peer-walk
// GetPeers hop, or a registry submission) and has not yet been directly,
// successfully probed to confirm its real pubkey.
type Node struct {
	ID              uuid.UUID       `json:"id"`
	Address         string          `json:"address"`
	PublicKey       []byte          `json:"public_key,omitempty"`
	DiscoverySource DiscoverySource `json:"discovery_source"`
	Tags            map[string]any  `json:"tags"`
	Label           *string         `json:"label,omitempty"`
	FirstSeen       time.Time       `json:"first_seen"`
	LastSeen        time.Time       `json:"last_seen"`

	// WalletHTTPPort, if non-nil, is the port this node's wallet-sync HTTP service
	// (minotari_node's [base_node.http_wallet_query_service], see
	// 0013_wallet_http_port.sql's migration comment and
	// Netmap-Wallet-HTTP-Port-Design-2026-09-19.md for the full feature background)
	// listens on, at an explicitly associated host of this node.
	//
	// HARD SAFETY RULE, non-negotiable: this field must NEVER be populated by inference
	// from any other data source -- not a P2P handshake, not peer-gossiped info, not an
	// RPC call to the node, not port-scanning, and not a guessed per-network default port
	// (mainnet 9000/stagenet 9001/nextnet 9002/localnet 9003/igor 9004/esmeralda 9005 --
	// knowing these defaults is exactly why this rule exists: it would be trivial, and
	// wrong, to "helpfully" fill this in). There are exactly two legitimate write paths in
	// the entire codebase:
	//   - an operator's own explicit NETMAP_OWNED_WALLET_HTTP_ADDRESSES env var entry (see
	//     internal/collector/collector.go's Collector.OwnedWalletHTTPPorts/
	//     syncOwnedWalletHTTPPorts), for nodes the operator runs themselves; or
	//   - a SEPARATE, dedicated public submission (POST /wallet-nodes -- deliberately NOT
	//     a field on POST /nodes' createNodeRequest, see PendingWalletSubmission's doc
	//     comment) linked to an already-known node purely by public-IP host match, gated
	//     by a SYNCHRONOUS sanity probe (walletHTTPClient.GetInfo against the submitted
	//     host:wallet_http_port) that must succeed before admin approval is even permitted
	//     to write this column (see internal/api/api.go's handleApproveWalletSubmission).
	// FinalizeWalletRegistration and SetNodeWalletHTTPPortByAddress bind
	// the port to that exact known host. A merge must preserve the pair.
	//
	// Additionally, this whole feature (both write paths' effective reachability, and
	// every read of this column by the collector's poll loop) is gated mainnet-only by the
	// -wallet-http-enabled flag (default false, see cmd/netmap/main.go) -- when false, the
	// POST /wallet-nodes submission/approval routes are unreachable AND the poll loop never
	// dials a populated wallet_http_port for any node, even a leftover value from manual DB
	// testing.
	//
	// Visibility is gated identically to Address: see internal/api/privacy.go's ScrubNode,
	// which only ever includes WalletHTTPPort in a PublicNode for a node whose
	// DiscoverySource already permits address exposure (registry_submitted or both) --
	// there is deliberately no separate, ungated way to learn this value.
	WalletHTTPPort *int `json:"wallet_http_port,omitempty"`
	// WalletHTTPHost stays internal. The dashboard can only display it
	// after matching it against this node's publicly visible addresses.
	WalletHTTPHost *string `json:"-"`
}

// NodeAddress is one address a node has ever been seen at. A node can have
// multiple simultaneously-valid addresses (onion, clearnet, IPv4/IPv6),
// each tracked as its own NodeAddress row.
type NodeAddress struct {
	ID        uuid.UUID `json:"id"`
	NodeID    uuid.UUID `json:"node_id"`
	Address   string    `json:"address"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// NodeInput was the input to the old UpsertNode method. Superseded by the
// explicit UpsertDiscoveredNode/UpsertConfirmedNode methods on Store, kept
// here only as a plain data holder for any remaining external callers
// that want to build a request; Store no longer accepts it directly.
type NodeInput struct {
	Address         string
	PublicKey       []byte
	DiscoverySource DiscoverySource
	Tags            map[string]any
	Label           *string
}

// NodeFilter filters the results of ListNodes. A zero-value NodeFilter
// applies no filtering and no pagination (returns every matching node) —
// this is relied upon by internal callers like the collector's Poll/
// Discover loops, which must always see the entire node set. Limit/Offset
// are strictly opt-in: a Limit of 0 means "no limit" (never a default),
// and an Offset of 0 means "start from the beginning". Pagination is
// offset-based, not cursor-based.
type NodeFilter struct {
	// DiscoverySource, if non-empty, restricts results to nodes with this
	// exact discovery_source value.
	DiscoverySource DiscoverySource

	// Limit, if > 0, caps the number of rows returned (SQL LIMIT). Zero
	// means unlimited.
	Limit int

	// Offset, if > 0, skips this many rows before returning results (SQL
	// OFFSET). Zero means no offset. Offset is meaningful even with
	// Limit == 0 (skip N, return the rest).
	Offset int

	// ReachableSince, if non-nil, restricts results to nodes with at
	// least one node_health row where reachable = true AND
	// ts >= *ReachableSince. A nil ReachableSince (the zero value)
	// means "no filtering" — this is a critical invariant: a
	// zero-value NodeFilter{} must remain completely unaffected by
	// this field's mere existence, since internal callers (e.g. the
	// collector's Poll loop, which calls ListNodes with a bare
	// storage.NodeFilter{}) rely on seeing every node, unconditionally,
	// forever.
	ReachableSince *time.Time

	// Confirmed, if non-nil, restricts results by whether a node has
	// been directly, successfully probed and thus has a known
	// PublicKey: true means public_key IS NOT NULL (confirmed nodes
	// only), false means public_key IS NULL (unconfirmed placeholder
	// nodes only). A nil Confirmed (the zero value) means "no
	// filtering", following the same nil-pointer / "unset means no
	// filtering" convention as ReachableSince above — a zero-value
	// NodeFilter{} must remain completely unaffected by this field's
	// mere existence. This backs the collector's split confirmed/
	// unconfirmed poll queues (see collector.PollOwnedConfirmed/
	// PollGenericConfirmed/PollUnconfirmed): confirmed nodes must be
	// pollable independently of however many unconfirmed placeholder
	// nodes exist, and vice versa.
	Confirmed *bool

	// HasHealthChecks, if non-nil, restricts results by whether a node
	// has at least one node_health row ever recorded for it: true means
	// "at least one health check exists", false means "zero health
	// checks exist" (i.e. never once probed, successfully or not — see
	// pollOnceWithSource in internal/collector/collector.go, which
	// records a health-check row on every PollOnce attempt regardless
	// of outcome, so "zero rows" really does mean "never attempted",
	// not just "never succeeded"). A nil HasHealthChecks (the zero
	// value) means "no filtering", following the same convention as
	// Confirmed/ReachableSince above — a zero-value NodeFilter{} must
	// remain completely unaffected by this field's mere existence. This
	// backs the collector's three-way confirmed/unconfirmed/
	// never-contacted poll-queue split (see collector.PollNeverContacted
	// and PollUnconfirmed's tightened filter): a never-contacted node is
	// Confirmed: false AND HasHealthChecks: false, while a "regular"
	// unconfirmed node (one with failed-probe history but no confirmed
	// pubkey yet) is Confirmed: false AND HasHealthChecks: true — the
	// two are mutually exclusive and exhaustive over the unconfirmed
	// population, so no node is ever double-polled or skipped by both
	// loops.
	HasHealthChecks *bool

	// Owned, if non-nil, restricts results by the exact same
	// pool-owned predicate as collector.isPoolOwned (see
	// internal/collector/collector.go): true means "tags contains
	// pool_owned: true (a JSON boolean, not a truthy string) OR a
	// non-empty owner string", false means neither. A nil Owned (the
	// zero value) means "no filtering", following the same convention
	// as Confirmed/HasHealthChecks above — a zero-value NodeFilter{}
	// must remain completely unaffected by this field's mere
	// existence. This backs the collector's independent owned/seed
	// discovery loop (see collector.DiscoverOwned), which needs to
	// find the (typically tiny) owned-node population without a full
	// unfiltered ListNodes scan over the entire node table on every
	// tick.
	Owned *bool

	// HasWalletHTTPPort, if non-nil, restricts results by whether a node has a non-null
	// wallet_http_port (see storage.Node.WalletHTTPPort's doc comment for the full
	// feature/safety-rule context): true means "wallet_http_port IS NOT NULL", false means
	// "wallet_http_port IS NULL". A nil HasWalletHTTPPort (the zero value) means "no
	// filtering", following the same nil-pointer / "unset means no filtering" convention as
	// Confirmed/HasHealthChecks/Owned above. This backs both the /wallet-nodes dashboard
	// page (internal/web) and internal/collector's wallet-sync-HTTP poll dispatch, which
	// both need exactly this population.
	HasWalletHTTPPort *bool

	// Owner, if non-empty, restricts results to nodes where
	// tags->>'owner' exactly equals this value (parameterized exact
	// match, not ILIKE/substring — this is an attribution tag, not a
	// search field). An empty Owner (the zero value) means "no
	// filtering", following the same convention as every other
	// optional field on this struct — a zero-value NodeFilter{} must
	// remain completely unaffected by this field's mere existence.
	// Backs GET /nodes' `?owner=` query param (see handleListNodes in
	// internal/api/api.go) and GET /v1/directory's `?owner=` narrowing
	// of the attributed population (see internal/api/directory.go).
	Owner string
}

// TopologyFilter filters/caps the result of ListTopology. A zero-value
// TopologyFilter (MaxNodes == 0 and MaxEdges == 0) applies no cap — every
// node and edge is returned, byte-for-byte identical to ListTopology's
// pre-capping behavior.
type TopologyFilter struct {
	// MaxNodes, if > 0, caps the returned node set to the top MaxNodes
	// nodes ranked by total peer-degree (see ListTopology's doc comment
	// for the exact ranking and edge-consistency rules). Zero means no
	// cap.
	MaxNodes int

	// MaxEdges, if > 0, caps the number of edges returned (see
	// ListTopology's doc comment for exactly which query this applies
	// to). Zero means no cap. MaxEdges is independent of MaxNodes — it
	// can be set alone or combined with it.
	MaxEdges int
}

// PeerEdge is a directed edge in the observed peer topology graph.
type PeerEdge struct {
	ID         uuid.UUID `json:"id"`
	FromNodeID uuid.UUID `json:"from_node_id"`
	ToNodeID   uuid.UUID `json:"to_node_id"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// NodeDegree is one row of a TopPeeredNodes result: a node and how many
// distinct other nodes it has an observed peer-edge with (in either
// direction) within the queried time window.
//
// The Live* fields (LiveDegree, LiveInDegree, LiveOutDegree,
// LiveOnionPeerCount, LiveClearnetPeerCount) are the confirmed-node
// subset of their corresponding raw totals above: only peers with a
// non-null public_key (i.e. actually confirmed via a successful probe,
// not just gossiped about) count toward them. This distinction exists
// because Tari's gossip protocol propagates stale/dead peer addresses —
// a real production node was observed with 539 total peers but only 61
// (11%) confirmed — so the raw totals alone can grossly overstate a
// node's actual live connectivity.
type NodeDegree struct {
	NodeID                uuid.UUID `json:"node_id"`
	Address               string    `json:"address"`
	Degree                int       `json:"degree"`
	InDegree              int       `json:"in_degree"`
	OutDegree             int       `json:"out_degree"`
	OnionPeerCount        int       `json:"onion_peer_count"`
	ClearnetPeerCount     int       `json:"clearnet_peer_count"`
	LiveDegree            int       `json:"live_degree"`
	LiveInDegree          int       `json:"live_in_degree"`
	LiveOutDegree         int       `json:"live_out_degree"`
	LiveOnionPeerCount    int       `json:"live_onion_peer_count"`
	LiveClearnetPeerCount int       `json:"live_clearnet_peer_count"`
}

// SeedCandidate is one node that qualifies as a suggested Tari seed node:
// opted into public disclosure via the registry (DiscoverySource
// registry_submitted or both) AND observed reachable=true in node_health
// within the queried `since` window. PublicKey and Addresses are the
// minimum needed to build one or more Tari config.toml peer_seeds lines
// (one line per address, same pubkey). See Store.ListSeedCandidates for
// the exact gating logic.
type SeedCandidate struct {
	NodeID    uuid.UUID
	PublicKey []byte
	Label     *string
	Tags      map[string]any
	Addresses []string
}

// HealthCheck is one recorded health-check result for a node.
type HealthCheck struct {
	ID             uuid.UUID   `json:"id"`
	NodeID         uuid.UUID   `json:"node_id"`
	Timestamp      time.Time   `json:"timestamp"`
	Reachable      bool        `json:"reachable"`
	ProbeSource    ProbeSource `json:"probe_source"`
	Height         *int64      `json:"height,omitempty"`
	ChainTipHeight *int64      `json:"chain_tip_height,omitempty"`
	Version        *string     `json:"version,omitempty"`
	LatencyMS      *int        `json:"latency_ms,omitempty"`
	RxtHashrate    *float64    `json:"rxt_hashrate,omitempty"`
	C29Hashrate    *float64    `json:"c29_hashrate,omitempty"`
	Sha3xHashrate  *float64    `json:"sha3x_hashrate,omitempty"`

	// PeerIdentityUpdatedAt is the peer's own self-reported
	// identity-signature timestamp (go-tari-lib/p2p's
	// PeerInfo.IdentitySignature.UpdatedAt, converted from Unix
	// seconds): when the peer itself last (re-)signed its P2P identity
	// claim, e.g. on restart or address change. It is NOT when this
	// health check was performed (see Timestamp for that) — see
	// 0009_peer_identity_updated_at.sql's migration comment for the
	// full rationale. Nil whenever the probe didn't go over P2P, the
	// peer sent no IdentitySignature, or the check was unreachable.
	PeerIdentityUpdatedAt *time.Time `json:"peer_identity_updated_at,omitempty"`
}

// IsLikelyDead applies the "3+ probes, zero successes" heuristic: a node
// with at least 3 recorded health checks in history and not a single
// Reachable == true among them is overwhelmingly likely to be
// permanently gone rather than just having a bad day — in production,
// 83% of nodes probed 3+ times never once succeed, so this is a
// deliberately simple, well-grounded proxy for "persistently dead", not
// a guess. Fewer than 3 history entries is never enough to conclude
// anything, so it always returns false in that case.
//
// This is the single canonical implementation of that heuristic, shared
// by internal/web's computeLikelyDead, internal/collector's
// collectorLikelyDead, and cmd/netmap's metrics-refresh poll-queue-
// backlog split (see that package's metrics.go) — it used to be
// duplicated once already (collector.go's collectorLikelyDead mirroring
// this package's web.go equivalent, kept in sync by doc-comment
// cross-reference only, since internal/collector must not import
// internal/web); moving it here (a package both already depend on)
// lets every caller share the exact same "most recent 3, all failed"
// windowing logic instead of drifting apart across a third copy.
// history is assumed to already be truncated/ordered the way callers
// need (e.g. GetNodeHistory's newest-first, limit-3 result) — this
// function itself doesn't care about order, only whether every entry in
// the given slice is unreachable.
func IsLikelyDead(history []HealthCheck) bool {
	if len(history) < 3 {
		return false
	}
	for _, h := range history {
		if h.Reachable {
			return false
		}
	}
	return true
}

// HealthCheckInput is the input to RecordHealthCheck.
type HealthCheckInput struct {
	NodeID         uuid.UUID
	Reachable      bool
	ProbeSource    ProbeSource
	Height         *int64
	ChainTipHeight *int64
	Version        *string
	LatencyMS      *int
	RxtHashrate    *float64
	C29Hashrate    *float64
	Sha3xHashrate  *float64

	// PeerIdentityUpdatedAt mirrors HealthCheck.PeerIdentityUpdatedAt —
	// see its doc comment above.
	PeerIdentityUpdatedAt *time.Time

	// Legacy attribution and one-health-row-per-node/batch key for direct
	// callers. Local probes leave both nil. Collector reports carry their
	// own event ID and attribution in ReportEvent. The attribution is
	// intentionally absent from public HealthCheck responses.
	ReportedByCollector *string
	ReportBatchID       *uuid.UUID

	// ObservedAddress is the address this transport actually probed. Satellite
	// delivery uses it when several addresses share one node ID. An empty value
	// keeps the legacy node-ID lookup for callers without probe context. It is
	// not a public response or a persisted column.
	ObservedAddress string
}

// PeerEdgeReportMeta is RecordPeerEdgeObservation's optional per-call metadata parameter --
// see that method's own doc comment on the Store interface for why it's a variadic struct
// rather than two new required parameters. Mirrors HealthCheckInput.ReportedByCollector/
// ReportBatchID's roles exactly, just for peer_edge_observations instead of node_health.
type PeerEdgeReportMeta struct {
	// FromAddress and ToAddress capture the endpoints of this particular
	// discovery observation for satellite delivery. Empty values keep the
	// legacy node-ID lookup. PostgreSQL edge storage ignores these hints.
	FromAddress string
	ToAddress   string

	// ReportedByCollector, if non-empty, records which trusted remote collector satellite
	// reported this edge -- see HealthCheckInput.ReportedByCollector's doc comment (Fix 4).
	ReportedByCollector string

	// ReportBatchID, if non-nil, is this batch's idempotency key -- see
	// HealthCheckInput.ReportBatchID's doc comment (Fix 3). Unlike node_health,
	// peer_edge_observations enforces this via a real partial UNIQUE index (see
	// 0012_report_batch_idempotency.sql) since it isn't a TimescaleDB hypertable candidate.
	ReportBatchID *uuid.UUID
}

// PendingSubmission is one row of the public node-submission review
// queue (see 0007_submission_queue.sql). A POST /nodes submission for an
// address that isn't already publicly opted-in creates one of these
// instead of directly touching the nodes table; a human reviewer then
// approves (promoting it into a real node via UpsertDiscoveredNode) or
// rejects it. Status is one of "pending", "approved", "rejected".
type PendingSubmission struct {
	ID              uuid.UUID  `json:"id"`
	Address         string     `json:"address"`
	Label           *string    `json:"label,omitempty"`
	OwnerTag        *string    `json:"owner_tag,omitempty"`
	Status          string     `json:"status"`
	SubmittedAt     time.Time  `json:"submitted_at"`
	ReviewedAt      *time.Time `json:"reviewed_at,omitempty"`
	RejectionReason *string    `json:"rejection_reason,omitempty"`
	PromotedNodeID  *uuid.UUID `json:"promoted_node_id,omitempty"`

	// ProbeAttemptedAt/ProbeReachable record the outcome of a best-effort,
	// pre-approval connectivity probe (see internal/api/probe.go). Both
	// are nil until the async probe finishes; ProbeReachable is then
	// true/false. This is informational only for the human reviewer —
	// it is never written to node_health/nodes (see 0008's migration
	// comment for why).
	ProbeAttemptedAt *time.Time `json:"probe_attempted_at,omitempty"`
	ProbeReachable   *bool      `json:"probe_reachable,omitempty"`
}

// PendingWalletSubmission is one row of the SEPARATE public wallet-node registration review
// queue (see 0014_wallet_node_submissions.sql), mirroring PendingSubmission's SHAPE
// (public submit -> queued 'pending' -> admin approve/reject) but as its own, independent
// resource -- NOT a field bolted onto PendingSubmission/nodes' base-node submission flow.
// See Netmap-Wallet-HTTP-Port-Design-2026-09-19.md and this feature's dispatch brief for the
// full rationale: this flow exists specifically to (a) require wallet_http_port explicitly
// and unconditionally (never optional, unlike the old bundled draft), (b) link to an
// ALREADY-KNOWN node purely by public-IP host match (never create a new node), and (c) gate
// admin approval behind a SYNCHRONOUS active-verification probe of the submitted port -- see
// handleApproveWalletSubmission's doc comment in internal/api/api.go.
//
// This entire flow (submission, admin review, and any effect on a node's own
// storage.Node.WalletHTTPPort) is reachable only when the mainnet-only -wallet-http-enabled
// flag is true (see cmd/netmap/main.go) -- it must not exist at all, functionally, on a
// testnet (esmeralda) deployment.
type PendingWalletSubmission struct {
	ID uuid.UUID `json:"id"`

	// Host is the public IP (or otherwise-syntactically-valid host, see
	// internal/api's validateSubmittedHost) being registered -- deliberately just the
	// host, NOT "host:port" -- since this flow's whole point (directive #2 in the
	// dispatch brief: "link via public IP's only") is linking to an existing node by its
	// host alone; the submitter is not required to know/reference that node's internal
	// ID or its base P2P port at all.
	Host string `json:"host"`

	// WalletHTTPPort is REQUIRED here (unlike the old bundled draft's optional field on
	// POST /nodes) -- this endpoint's entire purpose is registering this port, so a
	// missing/zero value is rejected at submission time (see
	// handleCreateWalletNodeSubmission), never persisted as a zero/nil placeholder.
	WalletHTTPPort int `json:"wallet_http_port"`

	Status          string     `json:"status"`
	SubmittedAt     time.Time  `json:"submitted_at"`
	ReviewedAt      *time.Time `json:"reviewed_at,omitempty"`
	RejectionReason *string    `json:"rejection_reason,omitempty"`

	// PromotedNodeID, once approved, is the id of the already-existing node this
	// submission's wallet_http_port was written onto -- "promoted" is a slight misnomer
	// carried over from PendingSubmission's naming convention for consistency (unlike
	// that flow, this one never creates a new node; it only ever links to one that
	// already existed at approval time). See mergeNodeInto's FK-repoint handling for this
	// column -- mirrors pending_submissions.promoted_node_id's own repoint, since the
	// linked node's id can itself be retired into another node's id via a later
	// pubkey-confirmation merge.
	PromotedNodeID *uuid.UUID `json:"promoted_node_id,omitempty"`

	// ProbeAttemptedAt/ProbeReachable record the outcome of a best-effort, non-blocking,
	// INFORMATIONAL-ONLY connectivity probe kicked off at submission time (see
	// probeWalletSubmission in internal/api/probe.go) -- for the admin reviewer's
	// benefit only, mirroring PendingSubmission's own ProbeAttemptedAt/ProbeReachable
	// fields exactly. This is NOT the enforcement gate -- see the ProbeSucceeded/
	// ProbeCheckedAt/ProbeIsSynced/ProbeHeight "matrix" fields below for that.
	ProbeAttemptedAt *time.Time `json:"probe_attempted_at,omitempty"`
	ProbeReachable   *bool      `json:"probe_reachable,omitempty"`

	// ProbeSucceeded/ProbeCheckedAt/ProbeIsSynced/ProbeHeight are the "permissions
	// matrix" (directive #3 in the dispatch brief) -- a small, honest record of exactly
	// what the SYNCHRONOUS, approval-gating sanity probe (walletHTTPClient.GetInfo
	// against ONLY GET /get_tip_info, see that client's hard safety-rule doc comment)
	// confirmed, recorded ONLY at successful-approval time (see
	// handleApproveWalletSubmission) -- never at submission time, and never for a
	// failed/rejected approval attempt (a failed approval attempt writes nothing here;
	// the submission stays 'pending' so a human can retry or reject it). This is
	// deliberately more than a bare "verified: true" boolean: it records precisely which
	// safe capability was checked (tip-info reachability + sync state + height) and
	// when, not a vague trust assertion.
	ProbeSucceeded *bool      `json:"probe_succeeded,omitempty"`
	ProbeCheckedAt *time.Time `json:"probe_checked_at,omitempty"`
	ProbeIsSynced  *bool      `json:"probe_is_synced,omitempty"`
	ProbeHeight    *int64     `json:"probe_height,omitempty"`
}

// WalletProbeOutcome is the outcome of the synchronous, approval-gating sanity probe --
// passed to Store.ApprovePendingWalletSubmission so it can populate the "permissions
// matrix" fields on PendingWalletSubmission (see that type's doc comment) as part of the
// SAME approval write, rather than a separate follow-up call. Only ever constructed by
// handleApproveWalletSubmission AFTER walletHTTPClient.GetInfo has already succeeded --
// there is no legitimate way to construct one representing a failed probe, since a failed
// probe never reaches the point of calling ApprovePendingWalletSubmission at all.
type WalletProbeOutcome struct {
	// IsSynced mirrors walletTipInfoResponse.IsSynced (internal/collector/
	// wallet_http_client.go) -- decoded by that client but, until now, discarded
	// everywhere else; this is the first place it's actually persisted.
	IsSynced bool

	// Height mirrors NodeInfo.Height (metadata.best_block_height from the same
	// /get_tip_info response) -- nil if the response carried no metadata block at all.
	Height *int64
}

// GeoIPEntry is one cached geoip_cache row: the resolved (or
// failed-to-resolve) location for a single IP address. See
// Store.GetGeoIPCache/UpsertGeoIPCache's doc comments for the exact
// cache-read-through contract this backs (the /map feature's spike --
// see BRIEF.md). LookupFailed distinguishes a genuine "ip-api.com
// couldn't geolocate this IP" result (Latitude/Longitude/City/Country
// left at their zero values) from a successful lookup -- callers must
// check LookupFailed rather than e.g. treating Latitude == 0 as
// "unknown", since (0, 0) is itself a valid (if unlikely) real
// coordinate.
type GeoIPEntry struct {
	IP           string    `json:"ip"`
	Latitude     float64   `json:"latitude"`
	Longitude    float64   `json:"longitude"`
	City         string    `json:"city"`
	Country      string    `json:"country"`
	LookedUpAt   time.Time `json:"looked_up_at"`
	LookupFailed bool      `json:"lookup_failed"`
}

// Pending submission status values. Kept as plain string constants
// (rather than a distinct named type like DiscoverySource/ProbeSource)
// since the CHECK constraint in 0007_submission_queue.sql is the real
// source of truth for valid values and nothing outside this package
// needs to branch on the type.
const (
	SubmissionStatusPending  = "pending"
	SubmissionStatusApproved = "approved"
	SubmissionStatusRejected = "rejected"
)
