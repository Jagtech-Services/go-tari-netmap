package remotestore

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func seedFixture(t *testing.T, s *Store, candidates ...seedListWireCandidate) {
	t.Helper()
	if candidates == nil {
		candidates = []seedListWireCandidate{}
	}
	body, err := json.Marshal(seedListWireResponse{Candidates: candidates})
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.HTTPClient.Transport = localEndpoint(func(*http.Request) (*http.Response, error) {
		return localReply(200, string(body))
	})
	if err := s.refreshCache(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func eligible(t *testing.T, s storage.Store) []storage.Node {
	t.Helper()
	yes, since := true, time.Now().Add(-time.Hour)
	nodes, err := s.ListNodes(t.Context(), storage.NodeFilter{Confirmed: &yes, ReachableSince: &since})
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

func TestSeedSnapshotWithdrawsAddressesWithoutRepublishingLocalHistory(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	ctx := t.Context()
	a := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "aa", Addresses: []string{"a:1", "old:2"}}
	b := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "bb", Addresses: []string{"b:1"}}
	seedFixture(t, s, a, b)
	view := s.SeedSnapshot()
	nodes := eligible(t, view)
	if len(nodes) != 2 {
		t.Fatalf("initial seeds = %+v", nodes)
	}
	// Caller mutation and local aliases must never change the public list.
	nodes[0].PublicKey[0] = 0
	n, err := s.UpsertConfirmedNode(ctx, "private:3", []byte{0xaa}, storage.DiscoverySourceP2P)
	if err != nil || n.ID != a.NodeID {
		t.Fatalf("local alias lookup: %+v, %v", n, err)
	}
	a.Addresses = []string{"new:4"}
	seedFixture(t, s, a)
	old, _ := view.ListNodeAddressesForNodes(ctx, []uuid.UUID{a.NodeID})
	if len(old[a.NodeID]) != 2 || old[a.NodeID][1].Address != "old:2" {
		t.Errorf("two reads crossed generations: %+v", old)
	}
	if _, err := s.GetNode(ctx, b.NodeID); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("withdrawn source-only entry still in scanner: %v", err)
	}
	current := s.SeedSnapshot()
	if nodes := eligible(t, current); len(nodes) != 1 || nodes[0].ID != a.NodeID || nodes[0].PublicKey[0] != 0xaa {
		t.Fatalf("refreshed seeds = %+v", nodes)
	}
	addrs, _ := current.ListNodeAddressesForNodes(ctx, []uuid.UUID{a.NodeID, b.NodeID})
	if got := addrs[a.NodeID]; len(got) != 1 || got[0].Address != "new:4" || len(addrs[b.NodeID]) != 0 {
		t.Errorf("republished local or withdrawn addresses: %+v", addrs)
	}
	historical, _ := s.ListNodeAddresses(ctx, a.NodeID)
	if len(historical) != 4 {
		t.Errorf("scanner lost historical addresses: %+v", historical)
	}
	seedFixture(t, s)
	if _, err := s.UpsertConfirmedNode(ctx, "new:4", []byte{0xaa}, storage.DiscoverySourceP2P); err != nil {
		t.Fatal(err)
	}
	if len(eligible(t, s)) != 0 || len(eligible(t, s.SeedSnapshot())) != 0 {
		t.Fatal("successful empty snapshot or local write left a peer advertised")
	}
	if n, err := s.GetNode(ctx, a.NodeID); err != nil || n.ID != a.NodeID {
		t.Errorf("withdrawal deleted locally confirmed peer: %+v, %v", n, err)
	}
	seedFixture(t, s, a)
	if nodes := eligible(t, s.SeedSnapshot()); len(nodes) != 1 || nodes[0].Address != "new:4" {
		t.Errorf("re-addition = %+v", nodes)
	}
}

func TestFailedSeedRefreshExpiresAtReadTimeAndLocalWritesDoNotRenewIt(t *testing.T) {
	cfg := testConfig("https://central.example")
	s := mustNewStore(t, cfg)
	a := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "aa", Addresses: []string{"a:1"}}
	seedFixture(t, s, a)
	good := s.DeliveryStats().LastSeedRefresh
	for _, body := range []string{"", `{}`, `{"candidates":null}`, `{"candidates":[]}{}`, `{"candidates":[{"node_id":"00000000-0000-0000-0000-000000000001","public_key":"zz","addresses":["a:1"]}]}`} {
		cfg.HTTPClient.Transport = localEndpoint(func(*http.Request) (*http.Response, error) { return localReply(200, body) })
		if err := s.refreshCache(t.Context()); err == nil {
			t.Errorf("invalid response succeeded: %s", body)
		}
		if got := s.DeliveryStats().LastSeedRefresh; !got.Equal(good) || len(eligible(t, s)) != 1 {
			t.Errorf("bad response changed valid snapshot: %s", body)
		}
	}
	s.seeds.refreshed = good.Add(-5 * DefaultCacheRefreshInterval)
	if err := s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: a.NodeID, ProbeSource: storage.ProbeSourceP2P, Reachable: true}); err != nil {
		t.Fatal(err)
	}
	if len(eligible(t, s)) != 0 || len(eligible(t, s.SeedSnapshot())) != 0 {
		t.Fatal("stale peer remained eligible despite expired snapshot")
	}
	seedFixture(t, s, a)
	if len(eligible(t, s)) != 1 {
		t.Fatal("valid refresh did not recover")
	}
}

func TestSeedPromotionConsolidatesSyntheticIDsAndRecentProbeHistory(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	ctx := t.Context()
	label := "local"
	a, err := s.UpsertDiscoveredNode(ctx, "a:1", storage.DiscoverySourceP2P, map[string]any{"owner": "ops"}, &label)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.UpsertConfirmedNode(ctx, "historical:2", []byte{0xaa}, storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(id uuid.UUID, source storage.ProbeSource, ok bool) {
		t.Helper()
		if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: id, ProbeSource: source, Reachable: ok}); err != nil {
			t.Fatal(err)
		}
	}
	probe(a.ID, storage.ProbeSourceP2P, true)
	probe(a.ID, storage.ProbeSourceP2P, false)
	probe(b.ID, storage.ProbeSourceGRPC, false)
	real := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "aa", Addresses: []string{"current:3", "a:1"}}
	seedFixture(t, s, real)
	// Old handles can still report the original address after promotion.
	probe(a.ID, storage.ProbeSourceP2P, false)
	if err := s.RecordPeerEdgeObservation(ctx, b.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if h := s.pendingHealth[3]; h.Address != "a:1" || h.PublicKey != "aa" {
		t.Errorf("in-flight probe misattributed: %+v", h)
	}
	if e := s.pendingEdges[0]; e.FromAddress != "historical:2" || e.ToAddress != "a:1" || e.FromPublicKey != "aa" || e.ToPublicKey != "aa" {
		t.Errorf("in-flight edge misattributed: %+v", e)
	}
	if nodes, _ := s.ListNodes(ctx, storage.NodeFilter{}); len(nodes) != 1 || nodes[0].ID != real.NodeID || nodes[0].Tags["owner"] != "ops" ||
		nodes[0].Label == nil || *nodes[0].Label != label || !nodes[0].FirstSeen.Equal(a.FirstSeen) {
		t.Fatalf("promotion lost identity or local metadata: %+v", nodes)
	}
	aliases, _ := s.ListNodeAddresses(ctx, real.NodeID)
	if len(aliases) != 3 || slices.ContainsFunc(aliases, func(a storage.NodeAddress) bool { return a.NodeID != real.NodeID }) {
		t.Errorf("merged aliases = %+v", aliases)
	}
	seedFixture(t, s, real)
	h, _ := s.GetNodeHistory(ctx, real.NodeID, 99)
	if len(h) != 3 || !storage.IsLikelyDead(h) || h[0].Timestamp.IsZero() || h[0].Timestamp.Before(h[1].Timestamp) || h[1].Timestamp.Before(h[2].Timestamp) {
		t.Fatalf("weekly backoff history = %+v", h)
	}
	h[0].Reachable = true
	unknown := uuid.New()
	batch, _ := s.GetNodeHistoryForNodes(ctx, []uuid.UUID{real.NodeID, a.ID, unknown}, 2)
	if len(batch[real.NodeID]) != 2 || batch[real.NodeID][0].Reachable || len(batch[a.ID]) != 2 || batch[unknown] == nil {
		t.Fatalf("batch history = %+v", batch)
	}
	last, _ := s.GetLatestHealthCheck(ctx, b.ID, storage.ProbeSourceGRPC)
	if last == nil || last.NodeID != real.NodeID || last.ProbeSource != storage.ProbeSourceGRPC {
		t.Errorf("latest source probe = %+v", last)
	}
	probe(real.NodeID, storage.ProbeSourceP2P, true)
	h, _ = s.GetNodeHistory(ctx, real.NodeID, 3)
	if storage.IsLikelyDead(h) || !h[0].Reachable {
		t.Errorf("recovery history = %+v", h)
	}
}

func TestConfirmedAddressReuseDoesNotMergeDifferentPublicKeys(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	ctx := t.Context()
	addr := "same:1"
	a := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "aa", Addresses: []string{addr}}
	seedFixture(t, s, a)
	b, err := s.UpsertConfirmedNode(ctx, addr, []byte{0xbb}, storage.DiscoverySourceP2P)
	if err != nil || b.ID == a.NodeID {
		t.Fatalf("different key overwrote existing ID: %+v, %v", b, err)
	}
	seedFixture(t, s, a)
	if n, _ := s.GetNode(ctx, b.ID); len(n.PublicKey) != 1 || n.PublicKey[0] != 0xbb {
		t.Fatalf("lost local key after refresh: %+v", n)
	}
	if peers := eligible(t, s.SeedSnapshot()); len(peers) != 1 || peers[0].PublicKey[0] != 0xaa {
		t.Fatalf("local key replaced published identity: %+v", peers)
	}
	other := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "bb", Addresses: []string{addr}}
	seedFixture(t, s, a, other)
	if count, _ := s.CountNodes(ctx, storage.NodeFilter{}); count != 2 {
		t.Errorf("shared address collapsed distinct keys, count=%d", count)
	}
	if n, _ := s.UpsertConfirmedNode(ctx, addr, []byte{0xbb}, storage.DiscoverySourceP2P); n.ID != other.NodeID {
		t.Errorf("confirmed key resolved to wrong node: %+v", n)
	}
}

func TestWithdrawnSeedCanFinishProbeWithoutReenteringDiscovery(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	a := seedListWireCandidate{NodeID: uuid.New(), PublicKey: "aa", Addresses: []string{"a:1"}}
	seedFixture(t, s, a)
	seedFixture(t, s)
	ctx := t.Context()
	if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: a.NodeID, ProbeSource: storage.ProbeSourceP2P}); err != nil {
		t.Fatalf("withdrawal broke in-flight caller: %v", err)
	}
	if count, _ := s.CountNodes(ctx, storage.NodeFilter{}); count != 0 || len(eligible(t, s.SeedSnapshot())) != 0 {
		t.Fatal("in-flight completion revived a withdrawn seed")
	}
	if len(s.pendingHealth) != 1 || s.pendingHealth[0].Address != "a:1" || s.pendingHealth[0].PublicKey != "aa" {
		t.Errorf("lost prior probe target: %+v", s.pendingHealth)
	}
	n, err := s.UpsertDiscoveredNode(ctx, "a:1", storage.DiscoverySourceP2P, nil, nil)
	if err != nil || n.ID == a.NodeID || len(n.PublicKey) != 0 {
		t.Errorf("stale alias resolved to withdrawn seed: %+v %v", n, err)
	}
	seedFixture(t, s)
	if _, ok := s.reportTargetLocked(a.NodeID); ok {
		t.Error("withdrawn handle retained indefinitely")
	}
}

func TestLocalConfirmationMergesAliasAndKeepsCapturedAddresses(t *testing.T) {
	ctx := t.Context()
	s := mustNewStore(t, testConfig("https://central.example"))
	a, err := s.UpsertConfirmedNode(ctx, "a:1", []byte("key"), storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.UpsertDiscoveredNode(ctx, "b:2", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{a.ID, b.ID, a.ID, b.ID} {
		if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: id, ProbeSource: storage.ProbeSourceP2P}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.UpsertConfirmedNode(ctx, "b:2", []byte("key"), storage.DiscoverySourceP2P)
	if err != nil || n.ID != a.ID {
		t.Fatalf("same-key alias identity changed: %+v %v", n, err)
	}
	addrs, _ := s.ListNodeAddressesForNodes(ctx, []uuid.UUID{a.ID, b.ID})
	if len(addrs[a.ID]) != 2 || !slices.Equal(addrs[b.ID], addrs[a.ID]) {
		t.Errorf("pre-promotion address resolution = %+v", addrs)
	}
	h, _ := s.GetNodeHistory(ctx, b.ID, 3)
	if len(h) != 3 || !storage.IsLikelyDead(h) {
		t.Fatalf("merged local history = %+v", h)
	}
	for i, check := range h {
		if check.ID != s.pendingHealth[3-i].EventID || check.NodeID != a.ID {
			t.Errorf("merged result %d is out of order: %+v", i, check)
		}
	}
	if s.pendingHealth[1].Address != "b:2" || s.pendingHealth[1].PublicKey != "" {
		t.Error("promotion changed a previously captured report")
	}
}
