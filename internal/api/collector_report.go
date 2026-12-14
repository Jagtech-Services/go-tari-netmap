package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// This file implements the trusted-collector ingestion channel: POST
// /internal/collectors/report. A remote collector satellite (see
// cmd/netmap-p2p-responder, retrofitted to run against internal/remotestore instead of a
// direct Postgres connection) batches up everything it observed since its last flush --
// confirmed nodes, placeholder-discovered nodes, health checks, and peer edges, all keyed by
// address rather than an internal node UUID (a satellite has no central node IDs of its own)
// -- and POSTs it here. Node resolution uses the same storage methods as
// local collection. Reported measurements also claim a durable receipt.

// This is a fundamentally different trust model from POST /nodes (see handleCreateNode): that
// endpoint is reachable by untrusted public submitters and queues to pending_submissions for
// human review. This endpoint is a small, operator-configured, single-operator (Alex) trusted
// channel -- writes are applied immediately, with no review queue, gated by a simple
// per-collector API key (see collector_auth.go) rather than adminauth's HTTP Basic Auth (a
// distinct concern from the human-operated /admin/* area).

// collectorReportRequest is the POST /internal/collectors/report request body.
type collectorReportRequest struct {
	// SelfIdentity is this collector's OWN advertised P2P address(es) -- the address(es) it
	// advertises via its own -public-tcp-addr/-onion3-addr equivalent (see
	// internal/remotestore's Config.SelfAddresses) -- used ONLY to tag that specific node
	// row with tags.role = "collector" (see applyCollectorReport's tagging step). This must
	// be explicit, never inferred from ConfirmedNodes/DiscoveredNodes/PeerEdges below, even
	// if one of their addresses happens to coincide with a self-identity address.
	SelfIdentity []string `json:"self_identity"`

	// ConfirmedNodes are nodes this collector directly confirmed (a real pubkey recovered
	// from a handshake or gRPC probe) since its last flush.
	ConfirmedNodes []collectorReportConfirmedNode `json:"confirmed_nodes"`

	// DiscoveredNodes are placeholder addresses seen via a peer walk, not yet confirmed.
	DiscoveredNodes []collectorReportDiscoveredNode `json:"discovered_nodes"`

	// HealthChecks carry the address and, when known, the observed public key.
	// The collector does not know the central database ID.
	HealthChecks []collectorReportHealthCheck `json:"health_checks"`

	// PeerEdges are directed (from_address, to_address) pairs this collector observed via
	// its own peer-graph walk.
	PeerEdges []collectorReportPeerEdge `json:"peer_edges"`
}

type collectorReportConfirmedNode struct {
	Address    string     `json:"address"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	// PublicKey is hex-encoded, matching this repo's other hex-over-the-wire pubkey
	// convention (see PublicSeedCandidate.PublicKey).
	PublicKey       string `json:"public_key"`
	DiscoverySource string `json:"discovery_source"`
}

type collectorReportDiscoveredNode struct {
	Address    string     `json:"address"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

// Both fields are optional as a pair for satellites deployed before receipt
// support. A new sender creates them once when recording each observation.
type collectorObservation struct {
	EventID    *uuid.UUID `json:"event_id,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

func (o collectorObservation) validate() error {
	if (o.EventID == nil) != (o.ObservedAt == nil) {
		return fmt.Errorf("event_id and observed_at must be supplied together")
	}
	if o.EventID != nil && (*o.EventID == uuid.Nil || o.ObservedAt.IsZero()) {
		return fmt.Errorf("event_id and observed_at must be nonzero")
	}
	return nil
}

func (o collectorObservation) event(collector string, batch uuid.UUID, index int, repeated bool) storage.ReportEvent {
	// Old senders can only identify a retry by its exact body. Include
	// the item's position so multiple transports and samples survive.
	event := storage.ReportEvent{Collector: collector, BatchID: batch, ObservedAt: o.ObservedAt}
	if o.EventID != nil {
		event.ID = *o.EventID
	} else {
		event.ID = uuid.NewSHA1(batch, []byte(strconv.Itoa(index)))
	}
	// The pre-upgrade receiver wrote at most one row per node or edge
	// per body. Keep that key on the first occurrence for lost acks
	// across an upgrade and distinguish later rows on the legacy index.
	if repeated {
		event.BatchID = uuid.NewSHA1(batch, []byte("item/"+strconv.Itoa(index)))
	}
	return event
}

type collectorReportHealthCheck struct {
	collectorObservation
	PublicKey             string     `json:"public_key,omitempty"`
	Address               string     `json:"address"`
	Reachable             bool       `json:"reachable"`
	ProbeSource           string     `json:"probe_source"`
	Height                *int64     `json:"height,omitempty"`
	ChainTipHeight        *int64     `json:"chain_tip_height,omitempty"`
	Version               *string    `json:"version,omitempty"`
	LatencyMS             *int       `json:"latency_ms,omitempty"`
	RxtHashrate           *float64   `json:"rxt_hashrate,omitempty"`
	C29Hashrate           *float64   `json:"c29_hashrate,omitempty"`
	Sha3xHashrate         *float64   `json:"sha3x_hashrate,omitempty"`
	PeerIdentityUpdatedAt *time.Time `json:"peer_identity_updated_at,omitempty"`
}

type collectorReportPeerEdge struct {
	collectorObservation
	FromPublicKey string `json:"from_public_key,omitempty"`
	ToPublicKey   string `json:"to_public_key,omitempty"`
	FromAddress   string `json:"from_address"`
	ToAddress     string `json:"to_address"`
}

// collectorReportResponse is the POST /internal/collectors/report response body: a count of
// how many of each batch item were successfully applied, for the reporting collector's own
// observability (see internal/remotestore, which logs these counts on a successful flush).
type collectorReportResponse struct {
	ConfirmedNodesApplied   int `json:"confirmed_nodes_applied"`
	DiscoveredNodesApplied  int `json:"discovered_nodes_applied"`
	HealthChecksApplied     int `json:"health_checks_applied"`
	PeerEdgesApplied        int `json:"peer_edges_applied"`
	HealthChecksDuplicate   int `json:"health_checks_duplicate,omitempty"`
	PeerEdgesDuplicate      int `json:"peer_edges_duplicate,omitempty"`
	ConfirmedNodesRejected  int `json:"confirmed_nodes_rejected,omitempty"`
	DiscoveredNodesRejected int `json:"discovered_nodes_rejected,omitempty"`
	HealthChecksRejected    int `json:"health_checks_rejected,omitempty"`
	PeerEdgesRejected       int `json:"peer_edges_rejected,omitempty"`
	SelfIdentityTagged      int `json:"self_identity_tagged"`
}

// validCollectorReportDiscoverySources is the closed set of storage.DiscoverySource values a
// reported confirmed node may declare on the wire, mirroring the CHECK constraint
// nodes.discovery_source itself enforces at the database level (see 0001_init.sql), validated
// here up front so a malformed value 400s instead of surfacing as an opaque 500 from the
// storage layer.
//
// IMPORTANT (trust-boundary fix, see this repo's readiness-review follow-up, Fix 6(a)): this
// set is validated for wire well-formedness ONLY. applyCollectorReport below ALWAYS applies a
// confirmed_nodes entry with discoverySource forced to storage.DiscoverySourceP2P, regardless
// of what a report claims here -- a satellite must never be able to mint a fully opted-in
// (registry_submitted/both) seed candidate merely by claiming that discovery_source and
// pairing it with a reachable=true health check in the same batch, since that would bypass
// the pending_submissions human-review queue the public POST /nodes path enforces for the
// exact same outcome. A previously-registry_submitted node (approved via that public path)
// that a satellite also observes still correctly becomes "both" -- UpsertConfirmedNode's own
// merge semantics (CASE WHEN discovery_source = $1 THEN discovery_source ELSE 'both' END)
// already handle that without this package needing to pass through the satellite's claim.
var validCollectorReportDiscoverySources = map[string]bool{
	string(storage.DiscoverySourceP2P):      true,
	string(storage.DiscoverySourceRegistry): true,
	string(storage.DiscoverySourceBoth):     true,
}

// validCollectorReportProbeSources is the closed set of storage.ProbeSource values a reported
// health check may declare, mirroring validCollectorReportDiscoverySources' role for
// storage.ProbeSource's own CHECK constraint.
var validCollectorReportProbeSources = map[string]bool{
	string(storage.ProbeSourceGRPC): true,
	string(storage.ProbeSourceP2P):  true,
}

// validateReportedAddress rejects a collector-reported "host:port" address that resolves to a
// private/reserved IP -- mirrors validateSubmittedHost's SSRF-hardening rejection (already
// applied to the public POST /nodes path) and cmd/netmap-p2p-responder's isClaimedAddressAllowed
// (already applied to self-claimed P2P identity addresses), for the exact same reason: this
// trusted-collector ingestion path's own UpsertDiscoveredNode/UpsertConfirmedNode calls feed
// straight into the same probe machinery that dials every address it's given, and
// "authenticated collector" is a DIFFERENT trust property from "safe address to dial" -- see
// this repo's readiness-review follow-up, Fix 6(b). Applied to every address field in a
// collector report (self_identity, confirmed_nodes/discovered_nodes/health_checks addresses,
// peer_edges from/to addresses) by validateCollectorReportRequest below.
//
// address is expected in this repo's "host:port" storage convention -- a bare host with no
// port (or any other unparseable value) is rejected outright, matching validateHostSyntax's
// own "syntactically well-formed or reject" discipline elsewhere in this package. A .onion
// host is never an IP -- net.ParseIP simply returns nil for it -- so it passes through
// unchanged, exactly like validateSubmittedHost's own onion handling.
func validateReportedAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if IsPrivateOrReservedIP(ip) {
		return fmt.Errorf("address %q is a private/reserved IP address, not allowed", address)
	}
	return nil
}

// validateCollectorReportRequest checks every item of req for well-formedness BEFORE any
// storage write is attempted -- see handleCollectorReport's doc comment for why this two-phase
// (validate everything, then apply) shape is used: a single malformed item must 400 the whole
// request rather than partially applying a batch and 500ing partway through.
func validateCollectorReportRequest(req collectorReportRequest) error {
	for i, addr := range req.SelfIdentity {
		if addr == "" {
			return fmt.Errorf("self_identity[%d]: address is required", i)
		}
		if err := validateReportedAddress(addr); err != nil {
			return fmt.Errorf("self_identity[%d]: %w", i, err)
		}
	}

	for i, n := range req.ConfirmedNodes {
		if n.ObservedAt != nil && n.ObservedAt.IsZero() {
			return fmt.Errorf("confirmed_nodes[%d]: observed_at must be nonzero", i)
		}
		if n.Address == "" {
			return fmt.Errorf("confirmed_nodes[%d]: address is required", i)
		}
		if err := validateReportedAddress(n.Address); err != nil {
			return fmt.Errorf("confirmed_nodes[%d]: %w", i, err)
		}
		if n.PublicKey == "" {
			return fmt.Errorf("confirmed_nodes[%d]: public_key is required", i)
		}
		if _, err := hex.DecodeString(n.PublicKey); err != nil {
			return fmt.Errorf("confirmed_nodes[%d]: public_key is not valid hex: %w", i, err)
		}
		if !validCollectorReportDiscoverySources[n.DiscoverySource] {
			return fmt.Errorf("confirmed_nodes[%d]: invalid discovery_source %q", i, n.DiscoverySource)
		}
	}

	for i, n := range req.DiscoveredNodes {
		if n.ObservedAt != nil && n.ObservedAt.IsZero() {
			return fmt.Errorf("discovered_nodes[%d]: observed_at must be nonzero", i)
		}
		if n.Address == "" {
			return fmt.Errorf("discovered_nodes[%d]: address is required", i)
		}
		if err := validateReportedAddress(n.Address); err != nil {
			return fmt.Errorf("discovered_nodes[%d]: %w", i, err)
		}
	}

	for i, h := range req.HealthChecks {
		if err := h.validate(); err != nil {
			return fmt.Errorf("health_checks[%d]: %w", i, err)
		}
		if _, err := hex.DecodeString(h.PublicKey); err != nil {
			return fmt.Errorf("health_checks[%d]: public_key is not valid hex: %w", i, err)
		}
		if h.Address == "" {
			return fmt.Errorf("health_checks[%d]: address is required", i)
		}
		if err := validateReportedAddress(h.Address); err != nil {
			return fmt.Errorf("health_checks[%d]: %w", i, err)
		}
		if !validCollectorReportProbeSources[h.ProbeSource] {
			return fmt.Errorf("health_checks[%d]: invalid probe_source %q", i, h.ProbeSource)
		}
	}

	for i, e := range req.PeerEdges {
		if err := e.validate(); err != nil {
			return fmt.Errorf("peer_edges[%d]: %w", i, err)
		}
		if _, err := hex.DecodeString(e.FromPublicKey); err != nil {
			return fmt.Errorf("peer_edges[%d]: from_public_key is not valid hex: %w", i, err)
		}
		if _, err := hex.DecodeString(e.ToPublicKey); err != nil {
			return fmt.Errorf("peer_edges[%d]: to_public_key is not valid hex: %w", i, err)
		}
		if e.FromAddress == "" {
			return fmt.Errorf("peer_edges[%d]: from_address is required", i)
		}
		if err := validateReportedAddress(e.FromAddress); err != nil {
			return fmt.Errorf("peer_edges[%d]: from_address: %w", i, err)
		}
		if e.ToAddress == "" {
			return fmt.Errorf("peer_edges[%d]: to_address is required", i)
		}
		if err := validateReportedAddress(e.ToAddress); err != nil {
			return fmt.Errorf("peer_edges[%d]: to_address: %w", i, err)
		}
	}

	return nil
}

// reportBatchIDNamespace is a fixed, arbitrary namespace UUID used only to derive a
// deterministic per-batch idempotency key from a collector report's raw request body bytes
// (see reportBatchIDFromBody below) -- mirrors internal/remotestore's own addressNamespace
// (identity.go) in spirit: a fixed namespace for a version-5 (SHA-1-based) UUID derivation,
// carrying no other meaning and never intended to change.
var reportBatchIDNamespace = uuid.MustParse("8f1a6b2e-2b8b-4b8e-9a4b-9a6e6b2e8f1a")

// Preserve the exact legacy digest. Old reports have no other identity.
// New reports use event_id across reordered or split batches.
func reportBatchIDFromBody(body []byte) uuid.UUID {
	return uuid.NewSHA1(reportBatchIDNamespace, body)
}

// handleCollectorReport applies a trusted remote collector satellite's batched observations
// after wrapCollectorAuth authenticates the request.
//
// Validation happens in two phases: validateCollectorReportRequest checks every item for
// well-formedness up front, so a malformed payload 400s without partially applying anything;
// only once the whole batch validates does applyCollectorReport start issuing storage writes.
//
// The authenticated collector's identity (name + configured self_identity allowlist) is read
// from r.Context() -- attached by wrapCollectorAuth (see collector_auth.go's
// collectorContext/collectorFromContext) -- and threaded into applyCollectorReport for
// attribution (Fix 4) and self_identity constraint (Fix 6(c)) purposes; see that function's
// own doc comment. The raw request body is read up front (rather than decoded directly off
// r.Body) so reportBatchIDFromBody can derive this batch's idempotency key (Fix 3) from
// exactly the bytes received, before JSON-decoding them.
func handleCollectorReport(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxCollectorReportBodyBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("read request body: %w", err))
			return
		}

		if len(rawBody) > maxCollectorReportBodyBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("collector report exceeds %d bytes", maxCollectorReportBodyBytes))
			return
		}
		var req collectorReportRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body: %w", err))
			return
		}

		if err := validateCollectorReportRequest(req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":                  err.Error(),
				"health_checks_rejected": len(req.HealthChecks),
				"peer_edges_rejected":    len(req.PeerEdges),
			})
			return
		}

		cc, _ := collectorFromContext(r.Context())
		batchID := reportBatchIDFromBody(rawBody)

		resp, err := applyCollectorReport(r.Context(), store, req, cc, batchID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		writeJSON(w, http.StatusOK, resp)
	}
}

// maxCollectorReportBodyBytes bounds a single POST /internal/collectors/report request body
// -- a generous 32MiB, well above what even an unbounded pre-Fix-3 flush would have produced
// in any realistic deployment, but still a genuine, enforced ceiling (io.ReadAll above would
// otherwise buffer an arbitrarily large body in memory) rather than no cap at all.
const maxCollectorReportBodyBytes = 32 << 20

// An address can change hands even within one batch. Keep the address-only
// resolution for legacy senders, plus each explicitly confirmed association.
// Do not turn an ambiguous or rejected reference into a measurement for
// whichever owner currently has the address.
type reportReference struct {
	address, key string
}

type reportNodeResolver struct {
	ctx      context.Context
	store    storage.Store
	ids      map[reportReference]uuid.UUID
	rejected map[reportReference]bool
}

func newReportNodeResolver(ctx context.Context, store storage.Store) *reportNodeResolver {
	return &reportNodeResolver{ctx: ctx, store: store, ids: make(map[reportReference]uuid.UUID), rejected: make(map[reportReference]bool)}
}

var errUnconfirmedReference = errors.New("collector: unconfirmed address and key")

func permanentReportConflict(err error) bool {
	return errors.Is(err, storage.ErrOwnerConflict) || errors.Is(err, storage.ErrWalletTargetChanged) || errors.Is(err, errUnconfirmedReference)
}

func (rr *reportNodeResolver) upsert(address string, key []byte, observedAt *time.Time) error {
	ref := reportReference{address, hex.EncodeToString(key)}
	legacy := reportReference{address: address}
	if rr.rejected[ref] {
		return errUnconfirmedReference
	}
	n, err := rr.store.UpsertReportedNode(rr.ctx, address, key, observedAt)
	if err != nil {
		if permanentReportConflict(err) {
			rr.rejected[ref] = true
			rr.rejected[legacy] = true
		}
		return err
	}
	rr.ids[legacy] = n.ID
	rr.ids[ref] = n.ID
	return nil
}

func (rr *reportNodeResolver) resolve(address, key string, observedAt *time.Time) (uuid.UUID, error) {
	ref := reportReference{address, strings.ToLower(key)}
	if rr.rejected[ref] {
		return uuid.Nil, errUnconfirmedReference
	}
	if id, ok := rr.ids[ref]; ok {
		return id, nil
	}
	if key == "" {
		// Legacy or placeholder-only measurement. Resolve a previously
		// unseen address using the clock of the original observation.
		if err := rr.upsert(address, nil, observedAt); err != nil {
			return uuid.Nil, err
		}
		return rr.ids[ref], nil
	}
	// A confirmation can precede this measurement in an earlier batch.
	// A measurement (including a failed probe) cannot confirm a new key.
	raw, err := hex.DecodeString(key)
	if err != nil {
		return uuid.Nil, err
	}
	n, err := rr.store.GetReportedNode(rr.ctx, address, raw)
	if errors.Is(err, storage.ErrNotFound) {
		rr.rejected[ref] = true
		return uuid.Nil, errUnconfirmedReference
	}
	if err != nil {
		return uuid.Nil, err
	}
	rr.ids[ref] = n.ID
	return n.ID, nil
}

// Confirmations and discoveries always use P2P provenance. Self tags are
// separately allowlisted. Each measurement claims its own receipt. Permanent
// identity conflicts are acknowledged as explicit rejections so later work
// can drain. Returning an error on transient failures keeps the batch retryable.
func applyCollectorReport(ctx context.Context, store storage.Store, req collectorReportRequest, collector collectorContext, batchID uuid.UUID) (collectorReportResponse, error) {
	var resp collectorReportResponse
	resolver := newReportNodeResolver(ctx, store)

	allowedSelfAddresses := make(map[string]bool, len(collector.SelfAddresses))
	for _, a := range collector.SelfAddresses {
		allowedSelfAddresses[a] = true
	}

	for _, cn := range req.ConfirmedNodes {
		pubkey, err := hex.DecodeString(cn.PublicKey)
		if err != nil {
			// Already validated by validateCollectorReportRequest -- unreachable in
			// practice, but fail loudly rather than silently skip if it somehow isn't.
			return collectorReportResponse{}, fmt.Errorf("confirmed_nodes: re-decode public_key for %s: %w", cn.Address, err)
		}
		// discoverySource is deliberately NOT storage.DiscoverySource(cn.DiscoverySource)
		// -- see this function's doc comment / validCollectorReportDiscoverySources' doc
		// comment for the Fix 6(a) trust-boundary rationale.
		if err := resolver.upsert(cn.Address, pubkey, cn.ObservedAt); err != nil {
			if permanentReportConflict(err) {
				resp.ConfirmedNodesRejected++
				continue
			}
			return collectorReportResponse{}, fmt.Errorf("confirmed_nodes: upsert %s: %w", cn.Address, err)
		}
		resp.ConfirmedNodesApplied++
	}

	for _, dn := range req.DiscoveredNodes {
		if err := resolver.upsert(dn.Address, nil, dn.ObservedAt); err != nil {
			if permanentReportConflict(err) {
				resp.DiscoveredNodesRejected++
				continue
			}
			return collectorReportResponse{}, fmt.Errorf("discovered_nodes: upsert %s: %w", dn.Address, err)
		}
		resp.DiscoveredNodesApplied++
	}

	// SelfIdentity tagging: see this function's doc comment for why this is a distinct,
	// explicit step rather than something folded into the loops above -- tags.role =
	// "collector" is applied ONLY to addresses named here AND present in
	// collector.SelfAddresses (Fix 6(c)), regardless of whether they also appear (by
	// coincidence or otherwise) in ConfirmedNodes/DiscoveredNodes/PeerEdges.
	for _, addr := range req.SelfIdentity {
		if !allowedSelfAddresses[addr] {
			log.Printf("api: collector %q reported self_identity address %q, which is not in its configured self-address allowlist -- skipping tagging (see NETMAP_COLLECTOR_SELF_ADDRESSES)", collector.Name, addr)
			continue
		}
		if _, err := store.UpsertDiscoveredNode(ctx, addr, storage.DiscoverySourceP2P, map[string]any{"role": collectorRoleTagValue}, nil); err != nil {
			return collectorReportResponse{}, fmt.Errorf("self_identity: tag %s: %w", addr, err)
		}
		resp.SelfIdentityTagged++
	}

	seenNodes := make(map[uuid.UUID]bool)
	for i, hc := range req.HealthChecks {
		nodeID, err := resolver.resolve(hc.Address, hc.PublicKey, hc.ObservedAt)
		if err != nil {
			if permanentReportConflict(err) {
				resp.HealthChecksRejected++
				continue
			}
			return collectorReportResponse{}, fmt.Errorf("health_checks: %w", err)
		}
		event := hc.event(collector.Name, batchID, i, seenNodes[nodeID])
		seenNodes[nodeID] = true
		inserted, err := store.RecordReportedHealth(ctx, event, storage.HealthCheckInput{
			NodeID:                nodeID,
			Reachable:             hc.Reachable,
			ProbeSource:           storage.ProbeSource(hc.ProbeSource),
			Height:                hc.Height,
			ChainTipHeight:        hc.ChainTipHeight,
			Version:               hc.Version,
			LatencyMS:             hc.LatencyMS,
			RxtHashrate:           hc.RxtHashrate,
			C29Hashrate:           hc.C29Hashrate,
			Sha3xHashrate:         hc.Sha3xHashrate,
			PeerIdentityUpdatedAt: hc.PeerIdentityUpdatedAt,
		})
		if err != nil {
			return collectorReportResponse{}, fmt.Errorf("health_checks: record for %s: %w", hc.Address, err)
		}
		if inserted {
			resp.HealthChecksApplied++
		} else {
			resp.HealthChecksDuplicate++
		}
	}

	seenEdges := make(map[[2]uuid.UUID]bool)
	for i, pe := range req.PeerEdges {
		fromID, err := resolver.resolve(pe.FromAddress, pe.FromPublicKey, pe.ObservedAt)
		if err != nil {
			if permanentReportConflict(err) {
				resp.PeerEdgesRejected++
				continue
			}
			return collectorReportResponse{}, fmt.Errorf("peer_edges: %w", err)
		}
		toID, err := resolver.resolve(pe.ToAddress, pe.ToPublicKey, pe.ObservedAt)
		if err != nil {
			if permanentReportConflict(err) {
				resp.PeerEdgesRejected++
				continue
			}
			return collectorReportResponse{}, fmt.Errorf("peer_edges: %w", err)
		}
		pair := [2]uuid.UUID{fromID, toID}
		event := pe.event(collector.Name, batchID, i, seenEdges[pair])
		seenEdges[pair] = true
		inserted, err := store.RecordReportedEdge(ctx, event, fromID, toID)
		if err != nil {
			return collectorReportResponse{}, fmt.Errorf("peer_edges: record %s -> %s: %w", pe.FromAddress, pe.ToAddress, err)
		}
		if inserted {
			resp.PeerEdgesApplied++
		} else {
			resp.PeerEdgesDuplicate++
		}
	}

	if resp.ConfirmedNodesRejected+resp.DiscoveredNodesRejected+resp.HealthChecksRejected+resp.PeerEdgesRejected > 0 {
		log.Printf("api: collector %q identity conflict or unconfirmed reference, rejected confirmations=%d discoveries=%d health=%d edges=%d",
			collector.Name, resp.ConfirmedNodesRejected, resp.DiscoveredNodesRejected, resp.HealthChecksRejected, resp.PeerEdgesRejected)
	}
	return resp, nil
}
