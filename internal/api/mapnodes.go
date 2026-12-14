package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/netaddr"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// MapNode is the public map projection of an owner-tagged node with a
// cached IPv4 location. It contains no raw address.
type MapNode struct {
	NodeID    uuid.UUID `json:"node_id"`
	Label     string    `json:"label"`
	Latitude  float64   `json:"latitude"`
	Longitude float64   `json:"longitude"`
	City      string    `json:"city"`
	Country   string    `json:"country"`
	HasOnion  bool      `json:"has_onion"`
}

// isMapEligible enforces the owner-tag and IPv4 requirements on both map
// routes. Owner attribution is independent of discovery source and does
// not by itself make a node's addresses visible through GET /nodes.
func isMapEligible(n storage.Node, addrs []storage.NodeAddress) bool {
	if !collector.HasOwnerTag(n) {
		return false
	}
	_, ok := firstIPv4Address(n, addrs)
	return ok
}

// firstIPv4Address returns the first IPv4 address found among addrs (or
// n.Address, following addressStrings' same fallback convention for
// nodes with no node_addresses rows recorded), via netaddr.IPv4Host.
func firstIPv4Address(n storage.Node, addrs []storage.NodeAddress) (string, bool) {
	for _, a := range addressStrings(n, addrs) {
		if ip, ok := netaddr.IPv4Host(a); ok {
			return ip, true
		}
	}
	return "", false
}

// handleNodesMap serves GET /nodes/map. Restrict the node and address
// reads to owner-tagged identities. As before, unresolved locations are
// omitted and the HTTP path only reads the collector's GeoIP cache.
func handleNodesMap(store storage.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes, err := store.ListAttributedNodes(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		if len(nodes) == 0 {
			writeJSON(w, http.StatusOK, []MapNode{})
			return
		}
		nodeIDs := make([]uuid.UUID, len(nodes))
		for i, n := range nodes {
			nodeIDs[i] = n.ID
		}
		addrsByNode, err := store.ListNodeAddressesForNodes(r.Context(), nodeIDs)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		type candidate struct {
			node storage.Node
			ipv4 string
		}
		var candidates []candidate
		ipSet := make(map[string]struct{})
		for _, n := range nodes {
			addrs := addrsByNode[n.ID]
			if !isMapEligible(n, addrs) {
				continue
			}
			ip, _ := firstIPv4Address(n, addrs) // guaranteed ok, isMapEligible already checked
			candidates = append(candidates, candidate{node: n, ipv4: ip})
			ipSet[ip] = struct{}{}
		}

		if len(ipSet) == 0 {
			writeJSON(w, http.StatusOK, []MapNode{})
			return
		}
		ips := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			ips = append(ips, ip)
		}

		cache, err := store.GetGeoIPCache(r.Context(), ips)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		out := make([]MapNode, 0, len(candidates))
		for _, c := range candidates {
			entry, ok := cache[c.ipv4]
			if !ok || entry.LookupFailed {
				// Never looked up yet, or persistently unresolvable --
				// omit rather than plot a meaningless (0, 0) marker.
				// See this handler's doc comment.
				continue
			}

			var label string
			if c.node.Label != nil {
				label = *c.node.Label
			}

			pn := ScrubNode(c.node, addrsByNode[c.node.ID])
			out = append(out, MapNode{
				NodeID:    c.node.ID,
				Label:     label,
				Latitude:  entry.Latitude,
				Longitude: entry.Longitude,
				City:      entry.City,
				Country:   entry.Country,
				HasOnion:  pn.HasOnion,
			})
		}

		writeJSON(w, http.StatusOK, out)
	}
}
