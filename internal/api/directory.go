package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// directoryClassAttributed/directoryClassAnonymous are the only two
// valid values of DirectoryNode.Class and the `?class=` query param
// (see handleDirectory below). The split is keyed OFF THE OWNER TAG
// (collector.HasOwnerTag) -- NEVER off storage.DiscoverySource -- per
// BRIEF.md: a node is very commonly discovery_source=p2p_discovered
// with an owner tag added on top later, so gating attribution on
// DiscoverySource would misclassify that real-world population as
// anonymous. DiscoverySource continues to control ONLY address-
// visibility (ScrubNode, unchanged).
const (
	directoryClassAttributed = "attributed"
	directoryClassAnonymous  = "anonymous"
)

// GeoPrecise is the full-precision geo projection for owner-tagged
// nodes with cached IPv4 locations, as on GET /nodes/map. A tag does
// not imply address visibility on GET /nodes.
type GeoPrecise struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	City      string  `json:"city"`
	Country   string  `json:"country"`
}

// GeoCoarse is the city/country-ONLY geo projection included on an
// `anonymous` DirectoryNode entry with a resolvable IPv4 address.
// Deliberately has NO Latitude/Longitude fields at all -- this is a
// genuinely new category of exposure beyond what GET /nodes/map does
// today (that endpoint never touches non-opted-in nodes), and the
// city/country-only cap is the explicit privacy boundary TariTalk
// Nodes' feed was scoped to accept (see BRIEF.md). Keeping this as its
// own Go type, with GeoPrecise's Latitude/Longitude fields structurally
// absent rather than present-but-zeroed, means a future refactor that
// tries to unify GeoPrecise/GeoCoarse into one shared field set fails
// to compile instead of silently leaking coordinates for an anonymous
// node -- a code reviewer can see the boundary at a glance instead of
// having to trust a runtime `if class == "anonymous" { ... }` branch
// that's one edit away from being deleted.
type GeoCoarse struct {
	City    string `json:"city"`
	Country string `json:"country"`
}

// DirectoryNode is one entry of the GET /v1/directory response body: a
// classification+coarse-geo feed for third-party consumers (see
// BRIEF.md's TariTalk Nodes background) -- NOT an address list. The
// real IPv4/IPv6/onion address string is NEVER included here, for ANY
// node, attributed or anonymous.
//
// GeoPrecise and GeoCoarse are never both set on the same entry --
// exactly one, or neither (no resolvable IPv4 / no geoip_cache entry
// yet / lookup failed), is ever populated, gated by Class (see
// classifyDirectoryNode below). See GeoCoarse's doc comment for why
// these are kept as two structurally distinct Go types rather than one
// shared field set.
type DirectoryNode struct {
	NodeID uuid.UUID `json:"node_id"`
	Label  string    `json:"label"`

	// Class is one of directoryClassAttributed/directoryClassAnonymous
	// -- see this file's const block doc comment for the owner-tag-not-
	// discovery-source classification rule.
	Class string `json:"class"`

	// Owner is the tags["owner"] value, included only for Class ==
	// "attributed" -- omitted (omitempty) for every anonymous entry,
	// matching this codebase's existing nullable-field JSON convention
	// (e.g. PublicSeedCandidate.Label's *string with omitempty in
	// api.go), just expressed as a plain string here since an
	// attributed node's owner is, by collector.HasOwnerTag's own
	// definition, always non-empty.
	Owner string `json:"owner,omitempty"`

	HasOnion  bool `json:"has_onion"`
	Confirmed bool `json:"confirmed"`

	GeoPrecise *GeoPrecise `json:"geo_precise,omitempty"`
	GeoCoarse  *GeoCoarse  `json:"geo_coarse,omitempty"`
}

// directoryResponse is the GET /v1/directory response body: a page of
// classified nodes plus the same pagination metadata shape as
// listNodesResponse (GET /nodes) -- Total/Limit/Offset/HasMore -- so a
// caller can walk every page without guessing page count from
// len(Nodes) alone.
type directoryResponse struct {
	Nodes   []DirectoryNode `json:"nodes"`
	Total   int             `json:"total"`
	Limit   int             `json:"limit"`
	Offset  int             `json:"offset"`
	HasMore bool            `json:"has_more"`
}

// DefaultDirectoryCacheTTL is the lifetime of one cached directory page.
// A nonpositive TTL disables storage while concurrent requests for the same
// page still share one read.
const DefaultDirectoryCacheTTL = 60 * time.Second

// directoryCacheKey builds the normalized cache key for one
// (owner, class, limit, offset) query-param combination -- called with
// the ALREADY-defaulted/clamped limit/offset (not the raw query string
// values), so e.g. an omitted `?limit=` and an explicit
// `?limit=100` (the default) collide on the same cache entry rather
// than needlessly computing/storing it twice.
func directoryCacheKey(owner, class string, limit, offset int) string {
	return fmt.Sprintf("owner=%s&class=%s&limit=%d&offset=%d", owner, class, limit, offset)
}

// classifyDirectoryNode reports n's directory class and, if attributed,
// its owner tag value. The SQL predicate in ListDirectoryPage must
// agree with collector.HasOwnerTag so filtering and projection match.
func classifyDirectoryNode(n storage.Node) (class string, owner string) {
	if collector.HasOwnerTag(n) {
		// HasOwnerTag already confirmed tags["owner"] is a non-empty
		// string, so this type assertion cannot fail.
		owner, _ = n.Tags["owner"].(string)
		return directoryClassAttributed, owner
	}
	return directoryClassAnonymous, ""
}

// buildDirectoryResponse pages in the database before issuing any address or
// GeoIP queries. Only the requested nodes participate in those batch reads.
// No outbound geo lookup is made on the request path.
func buildDirectoryResponse(ctx context.Context, store storage.Store, owner, class string, limit, offset int) (directoryResponse, error) {
	filter := storage.DirectoryFilter{Owner: owner, Limit: limit, Offset: offset}
	if class != "" {
		attributed := class == directoryClassAttributed
		filter.Attributed = &attributed
	}
	nodes, total, err := store.ListDirectoryPage(ctx, filter)
	if err != nil {
		return directoryResponse{}, err
	}

	resp := directoryResponse{
		Nodes:   make([]DirectoryNode, len(nodes)),
		Total:   total,
		Limit:   limit,
		Offset:  offset,
		HasMore: offset < total-len(nodes),
	}
	if len(nodes) == 0 {
		return resp, nil
	}

	nodeIDs := make([]uuid.UUID, len(nodes))
	for i, n := range nodes {
		nodeIDs[i] = n.ID
	}
	addrsByNode, err := store.ListNodeAddressesForNodes(ctx, nodeIDs)
	if err != nil {
		return directoryResponse{}, err
	}

	pageIPs := make([]string, len(nodes))
	seen := make(map[string]bool)
	var ips []string
	for i, n := range nodes {
		addrs := addrsByNode[n.ID]
		public := ScrubNode(n, addrs)
		d := &resp.Nodes[i]
		d.NodeID = n.ID
		d.Class, d.Owner = classifyDirectoryNode(n)
		d.Confirmed = len(public.PublicKey) > 0
		d.HasOnion = public.HasOnion
		if n.Label != nil {
			d.Label = *n.Label
		}
		if ip, ok := firstIPv4Address(n, addrs); ok {
			pageIPs[i] = ip
			if !seen[ip] {
				ips = append(ips, ip)
				seen[ip] = true
			}
		}
	}

	if len(ips) == 0 {
		return resp, nil
	}
	geoCache, err := store.GetGeoIPCache(ctx, ips)
	if err != nil {
		return directoryResponse{}, err
	}
	for i, ip := range pageIPs {
		geo, ok := geoCache[ip]
		if ip == "" || !ok || geo.LookupFailed {
			continue
		}
		d := &resp.Nodes[i]
		switch d.Class {
		case directoryClassAttributed:
			d.GeoPrecise = &GeoPrecise{
				Latitude: geo.Latitude, Longitude: geo.Longitude,
				City: geo.City, Country: geo.Country,
			}
		case directoryClassAnonymous:
			d.GeoCoarse = &GeoCoarse{City: geo.City, Country: geo.Country}
		}
	}
	return resp, nil
}

// handleDirectory serves GET /v1/directory. Each normalized combination of
// owner, class, limit and offset shares one cache entry. Owner is an exact
// tag match and class restricts attribution independently of discovery source.
func handleDirectory(ctx context.Context, store storage.Store, cacheTTL time.Duration) http.HandlerFunc {
	cache := newDirectoryCache(ctx, cacheTTL)

	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		owner := query.Get("owner")
		class := query.Get("class")
		if class != "" && class != directoryClassAttributed && class != directoryClassAnonymous {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid class %q, must be %q or %q", class, directoryClassAttributed, directoryClassAnonymous))
			return
		}

		limit := defaultNodeListLimit
		if v := query.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				n = defaultNodeListLimit
			}
			limit = n
		}
		if limit > maxNodeListLimit {
			limit = maxNodeListLimit
		}

		offset := 0
		if v := query.Get("offset"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				writeError(w, http.StatusBadRequest, errors.New("invalid offset"))
				return
			}
			offset = n
		}

		key := directoryCacheKey(owner, class, limit, offset)
		body, err := cache.load(r.Context(), key, func(ctx context.Context) ([]byte, error) {
			resp, err := buildDirectoryResponse(ctx, store, owner, class, limit, offset)
			if err != nil {
				return nil, err
			}
			body, err := json.Marshal(resp)
			if err != nil {
				return nil, err
			}
			// Match writeJSON's trailing newline on both cache misses and hits.
			return append(body, '\n'), nil
		})
		if err != nil {
			if errors.Is(err, errDirectoryBusy) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, errDirectoryBusy)
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}
