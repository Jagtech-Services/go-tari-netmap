package api_test

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestCollectorReportValidatesIdentityFieldsBeforeWriting(t *testing.T) {
	srv, store := newTestServer(t, nil)
	for _, part := range []string{
		`"confirmed_nodes":[{"address":"198.51.100.1:18189","public_key":"aa","discovery_source":"p2p_discovered","observed_at":"0001-01-01T00:00:00Z"}]`,
		`"discovered_nodes":[{"address":"198.51.100.1:18189","observed_at":"0001-01-01T00:00:00Z"}]`,
		`"health_checks":[{"address":"198.51.100.1:18189","probe_source":"grpc","public_key":"zz"}]`,
		`"peer_edges":[{"from_address":"198.51.100.1:18189","to_address":"198.51.100.2:18189","from_public_key":"f"}]`,
		`"peer_edges":[{"from_address":"198.51.100.1:18189","to_address":"198.51.100.2:18189","to_public_key":"zz"}]`,
	} {
		checkReportCounts(t, srv.URL, "{"+part+"}", http.StatusBadRequest, nil)
	}
	nodes, err := store.ListNodes(t.Context(), storage.NodeFilter{})
	if err != nil || len(nodes) != 0 {
		t.Fatalf("wrote invalid identities: %d nodes, %v", len(nodes), err)
	}
}

func TestCollectorReportKeyReferencesRequireKnownAddresses(t *testing.T) {
	srv, store := newTestServer(t, nil)
	ctx := t.Context()
	const primary = "198.51.100.110:18189"
	const alias = "198.51.100.111:18189"
	const unknown = "198.51.100.112:18189"
	old := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	confirmation := fmt.Sprintf(`{"confirmed_nodes":[
		{"address":%q,"public_key":"beef","discovery_source":"p2p_discovered","observed_at":%q},
		{"address":%q,"public_key":"beef","discovery_source":"p2p_discovered","observed_at":%q}
	]}`, primary, old.Format(time.RFC3339Nano), alias, old.Format(time.RFC3339Nano))
	checkReportCounts(t, srv.URL, confirmation, 200, map[string]int{"confirmed_nodes_applied": 2})
	// One registered alias, one unknown address, one unknown key. A
	// failed observation cannot create a new association by itself.
	body := fmt.Sprintf(`{"health_checks":[
		{"address":%q,"public_key":"BEEF","probe_source":"p2p","reachable":true},
		{"address":%q,"public_key":"beef","probe_source":"grpc","reachable":false},
		{"address":%q,"public_key":"cafe","probe_source":"grpc","reachable":false}
	],"peer_edges":[
		{"from_address":%q,"from_public_key":"beef","to_address":%q,"to_public_key":"beef"},
		{"from_address":%q,"from_public_key":"cafe","to_address":%q}
	]}`, alias, unknown, primary, primary, unknown, primary, unknown)
	checkReportCounts(t, srv.URL, body, 200, map[string]int{"health_checks_applied": 1, "health_checks_rejected": 2, "peer_edges_applied": 0, "peer_edges_rejected": 2})
	n, err := store.GetReportedNode(ctx, primary, []byte{0xbe, 0xef})
	if err != nil || !n.LastSeen.Equal(old) {
		t.Fatalf("reference refreshed an existing node: %v %v", n.LastSeen, err)
	}
	if _, err := store.GetReportedNode(ctx, unknown, n.PublicKey); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("claimed unknown association: %v", err)
	}
	h, err := store.GetNodeHistory(ctx, n.ID, 10)
	if err != nil || len(h) != 1 || !h[0].Reachable {
		t.Fatalf("applied history %+v err=%v", h, err)
	}
}

func TestCollectorReportOwnerConflictRejectsOnlyDependentRecords(t *testing.T) {
	srv, store := newTestServer(t, nil)
	ctx := t.Context()
	const a = "198.51.100.31:18189"
	const b = "198.51.100.32:18189"
	const independent = "198.51.100.33:18189"
	known, err := store.UpsertConfirmedNode(ctx, a, []byte{0xab}, storage.DiscoverySourceRegistry)
	if err != nil {
		t.Fatal(err)
	}
	for addr, owner := range map[string]string{a: "Alice", b: "Bob"} {
		if _, err := store.UpsertDiscoveredNode(ctx, addr, storage.DiscoverySourceRegistry, map[string]any{"owner": owner}, nil); err != nil {
			t.Fatal(err)
		}
	}
	body := fmt.Sprintf(`{
		"confirmed_nodes":[{"address":%[1]q,"public_key":"ab","discovery_source":"p2p_discovered"}],
		"discovered_nodes":[{"address":%[1]q},{"address":%[2]q}],
		"health_checks":[
			{"address":%[1]q,"public_key":"AB","probe_source":"grpc"},
			{"address":%[1]q,"probe_source":"p2p"},
			{"address":%[2]q,"probe_source":"p2p","reachable":true}
		],
		"peer_edges":[{"from_address":%[2]q,"to_address":%[1]q}]
	}`, b, independent)
	checkReportCounts(t, srv.URL, body, 200, map[string]int{
		"confirmed_nodes_rejected": 1, "confirmed_nodes_applied": 0,
		"discovered_nodes_rejected": 1, "discovered_nodes_applied": 1,
		"health_checks_rejected": 2, "health_checks_applied": 1,
		"peer_edges_rejected": 1, "peer_edges_applied": 0,
	})
	nodes, err := store.ListNodes(ctx, storage.NodeFilter{})
	if err != nil || len(nodes) != 3 {
		t.Fatalf("nodes %v err=%v", nodes, err)
	}
	for _, n := range nodes {
		h, err := store.GetNodeHistory(ctx, n.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		switch n.Address {
		case a:
			if n.ID != known.ID || n.Tags["owner"] != "Alice" || len(h) != 0 {
				t.Error("changed owner or credited conflicted samples on known key")
			}
		case b:
			if n.PublicKey != nil || n.Tags["owner"] != "Bob" || len(h) != 0 {
				t.Error("changed owner or credited conflicted samples on placeholder")
			}
		case independent:
			if len(h) != 1 || !h[0].Reachable {
				t.Error("independent measurement missing")
			}
		default:
			t.Fatalf("unexpected node %v", n.Address)
		}
	}
}
