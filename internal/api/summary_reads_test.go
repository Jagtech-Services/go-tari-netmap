package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jagtech-Services/go-tari-netmap/internal/adminauth"
	"github.com/Jagtech-Services/go-tari-netmap/internal/api"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type mapReadStore struct {
	storage.Store
	candidates []int
	addresses  []int
	ips        []string
}

func (*mapReadStore) ListNodes(context.Context, storage.NodeFilter) ([]storage.Node, error) {
	return nil, errors.New("unexpected whole-population node read")
}

func (s *mapReadStore) ListAttributedNodes(ctx context.Context) ([]storage.Node, error) {
	nodes, err := s.Store.ListAttributedNodes(ctx)
	s.candidates = append(s.candidates, len(nodes))
	return nodes, err
}

func (s *mapReadStore) ListNodeAddressesForNodes(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]storage.NodeAddress, error) {
	s.addresses = append(s.addresses, len(ids))
	return s.Store.ListNodeAddressesForNodes(ctx, ids)
}

func (s *mapReadStore) GetGeoIPCache(ctx context.Context, ips []string) (map[string]storage.GeoIPEntry, error) {
	if len(ips) == 0 {
		return nil, errors.New("unexpected empty geo read")
	}
	s.ips = append(s.ips, ips...)
	return s.Store.GetGeoIPCache(ctx, ips)
}

func TestNodesMapEndpointReadsOnlyAttributedNodes(t *testing.T) {
	ctx := t.Context()
	s := &mapReadStore{Store: newTestStore(t)}
	handler := api.NewRouter(ctx, s, nil, nil, nil, true, adminauth.Credentials{}, nil,
		api.DefaultStatsCacheTTL, api.DefaultDirectoryCacheTTL, api.DefaultExtendedMapCacheTTL)
	add := func(addr string, tags map[string]any) storage.Node {
		t.Helper()
		n, err := s.UpsertDiscoveredNode(ctx, addr, storage.DiscoverySourceP2P, tags, nil)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	get := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/nodes/map", nil))
		var nodes []api.MapNode
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &nodes) != nil || nodes == nil ||
			len(nodes) != want || bytes.Contains(w.Body.Bytes(), []byte("192.0.2.")) {
			t.Fatalf("map response %d: %s", w.Code, w.Body)
		}
	}
	for i, tags := range []map[string]any{nil, {"pool_owned": true}, {"owner": true}, {"owner": 1}, {"owner": ""}} {
		add(fmt.Sprintf("192.0.2.%d:1", i+1), tags)
	}
	get(0)
	add("example.onion:1", map[string]any{"owner": "A"})
	get(0)
	add("192.0.2.99:1", map[string]any{"owner": "B"})
	add("192.0.2.99:2", map[string]any{"owner": "C"})
	if err := s.UpsertGeoIPCache(ctx, []storage.GeoIPEntry{{IP: "192.0.2.99", City: "City", LookedUpAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	get(2)
	if !slices.Equal(s.candidates, []int{0, 1, 3}) ||
		!slices.Equal(s.addresses, []int{1, 3}) || !slices.Equal(s.ips, []string{"192.0.2.99"}) {
		t.Fatalf("candidates=%v addresses=%v IPs=%v", s.candidates, s.addresses, s.ips)
	}
}

func TestStreamedCapabilityCounts(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Test fallback when aliases are missing, ignore the primary address
	// when aliases do exist, and count each capability once per node.
	if _, err := pool.Exec(ctx, `
		INSERT INTO nodes (address, discovery_source, public_key) VALUES
			('[2001:db8::1]:1', 'registry_submitted', decode('aa', 'hex')),
			('192.0.2.3:1', 'p2p_discovered', NULL),
			('bad', 'both', NULL),
			('', 'p2p_discovered', decode('bb', 'hex'));
		INSERT INTO node_addresses(node_id, address)
			SELECT id, 'Hidden.ONION:1' FROM nodes WHERE address = '192.0.2.3:1';
		INSERT INTO node_addresses(node_id, address)
			SELECT id, a FROM nodes CROSS JOIN unnest(ARRAY['x.onion:1','192.0.2.4:1','[::1]:1','bad']) a
			WHERE nodes.address = 'bad'`); err != nil {
		t.Fatal(err)
	}
	want := api.NodeCounts{Total: 4, Registry: 1, P2P: 2, Both: 1, Confirmed: 2, Unconfirmed: 2,
		OnionCapable: 2, ClearnetCapable: 2, ClearnetOnly: 1}
	s := &mapReadStore{Store: store}
	if got, err := api.FetchNodeCounts(ctx, s); err != nil || got != want || len(s.addresses) > 0 {
		t.Fatalf("summary = %+v, %v, full address batches = %v, want %+v", got, err, s.addresses, want)
	}
}
