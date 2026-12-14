package remotestore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// Exercise the serialized JSON, including exact retry bytes, without a listener.
type reportTransport func(body []byte) error

func (send reportTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if err := send(body); err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"confirmed_nodes_applied":2,"discovered_nodes_applied":0,"health_checks_applied":3,"peer_edges_applied":2,"self_identity_tagged":1}`)),
	}, nil
}

func enqueueNode(t *testing.T, s *Store, addr string) uuid.UUID {
	t.Helper()
	n, err := s.UpsertConfirmedNode(t.Context(), addr, []byte(addr), storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	return n.ID
}

func TestObservationWireFormatAndLegacyCompatibility(t *testing.T) {
	cfg := testConfig("https://central.example")
	var raw []byte
	cfg.HTTPClient.Transport = reportTransport(func(body []byte) error {
		raw = body
		return nil
	})
	s := mustNewStore(t, cfg)
	before := time.Now().UTC().Truncate(time.Microsecond)
	a := enqueueNode(t, s, "198.51.100.10:18189")
	b := enqueueNode(t, s, "198.51.100.11:18189")
	if _, err := s.UpsertDiscoveredNode(t.Context(), "198.51.100.12:18189", storage.DiscoverySourceP2P, nil, nil); err != nil {
		t.Fatal(err)
	}

	height, tip, version, latency := int64(42), int64(43), "v1", 17
	rxt, c29, sha := 1.1, 2.2, 3.3
	signed := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	in := storage.HealthCheckInput{
		NodeID: a, ProbeSource: storage.ProbeSourceP2P, Reachable: true,
		Height: &height, ChainTipHeight: &tip, Version: &version, LatencyMS: &latency,
		RxtHashrate: &rxt, C29Hashrate: &c29, Sha3xHashrate: &sha, PeerIdentityUpdatedAt: &signed,
	}
	for range 2 {
		if err := s.RecordHealthCheck(t.Context(), in); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordPeerEdgeObservation(t.Context(), a, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: a, ProbeSource: storage.ProbeSourceGRPC}); err != nil {
		t.Fatal(err)
	}
	after := time.Now()

	// Simulate input reuse and a delayed flush. These changes must never be
	// reflected in the already queued events.
	height, tip, version, latency = 0, 0, "v2", 0
	rxt, c29, sha, signed = 0, 0, 0, time.Time{}
	time.Sleep(time.Millisecond)
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The older handler uses json.Unmarshal into a struct with no event fields.
	var legacy struct {
		Confirmed []struct {
			Address         string `json:"address"`
			PublicKey       string `json:"public_key"`
			DiscoverySource string `json:"discovery_source"`
		} `json:"confirmed_nodes"`
		Discovered []struct {
			Address string `json:"address"`
		} `json:"discovered_nodes"`
		Health []struct {
			Address     string `json:"address"`
			ProbeSource string `json:"probe_source"`
			Reachable   bool   `json:"reachable"`
		} `json:"health_checks"`
		Edges []struct {
			From string `json:"from_address"`
			To   string `json:"to_address"`
		} `json:"peer_edges"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if len(legacy.Confirmed) != 2 || legacy.Confirmed[0].Address != "198.51.100.10:18189" ||
		legacy.Confirmed[0].PublicKey == "" || legacy.Confirmed[0].DiscoverySource != "p2p_discovered" ||
		len(legacy.Discovered) != 1 || legacy.Discovered[0].Address != "198.51.100.12:18189" ||
		len(legacy.Health) != 3 || legacy.Health[0].ProbeSource != "p2p" || !legacy.Health[0].Reachable ||
		legacy.Health[2].ProbeSource != "grpc" || legacy.Health[2].Reachable || len(legacy.Edges) != 2 ||
		legacy.Edges[0].From != legacy.Health[0].Address || legacy.Edges[0].To != "198.51.100.11:18189" {
		t.Fatalf("legacy report lost or changed fields: %+v", legacy)
	}

	var report reportWireRequest
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	h := report.HealthChecks[0]
	if h.Height == nil || *h.Height != 42 || h.ChainTipHeight == nil || *h.ChainTipHeight != 43 ||
		h.Version == nil || *h.Version != "v1" || h.LatencyMS == nil || *h.LatencyMS != 17 ||
		h.RxtHashrate == nil || *h.RxtHashrate != 1.1 || h.C29Hashrate == nil || *h.C29Hashrate != 2.2 ||
		h.Sha3xHashrate == nil || *h.Sha3xHashrate != 3.3 || h.PeerIdentityUpdatedAt == nil || h.PeerIdentityUpdatedAt.Year() != 2025 {
		t.Errorf("queued measurements changed with caller-owned input: %+v", h)
	}
	// Read by the actual wire tags so a coordinated typo in the sender and
	// its decoder cannot hide a protocol change.
	type stamp struct {
		ID         uuid.UUID `json:"event_id"`
		ObservedAt time.Time `json:"observed_at"`
	}
	var events struct {
		Confirmed  []stamp `json:"confirmed_nodes"`
		Discovered []stamp `json:"discovered_nodes"`
		Health     []stamp `json:"health_checks"`
		Edges      []stamp `json:"peer_edges"`
	}
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatal(err)
	}
	seen := make(map[uuid.UUID]bool)
	for _, event := range append(events.Health, events.Edges...) {
		if id := event.ID; id.Version() != 4 || id.Variant() != uuid.RFC4122 || seen[id] {
			t.Fatalf("event IDs must be distinct UUIDv4 values, got %s", id)
		}
		seen[event.ID] = true
	}
	for _, event := range slices.Concat(events.Confirmed, events.Discovered, events.Health, events.Edges) {
		if ts := event.ObservedAt; ts.Location() != time.UTC || ts.Nanosecond()%1000 != 0 || ts.Before(before) || ts.After(after) {
			t.Errorf("observed_at = %s, want UTC enqueue time at microsecond precision", ts)
		}
	}
}

func TestReportUsesKeysAtEnqueueAcrossSharedAddressAndPriorBatch(t *testing.T) {
	ctx := t.Context()
	const address = "198.51.100.21:18189"
	s := mustNewStore(t, testConfig("https://central.example"))
	type payload struct {
		Health []map[string]any `json:"health_checks"`
		Edges  []map[string]any `json:"peer_edges"`
	}
	var sent []payload
	s.cfg.HTTPClient.Transport = reportTransport(func(body []byte) error {
		var report payload
		if err := json.Unmarshal(body, &report); err != nil {
			return err
		}
		sent = append(sent, report)
		// All pending records fit in one batch here. Verify the byte cap
		// includes the new fields, down to the serialized timestamp length.
		var raw map[string][]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return err
		}
		delete(raw, "self_identity")
		var size int
		for _, records := range raw {
			for _, record := range records {
				size += len(record)
			}
		}
		if got := s.DeliveryStats().PendingBytes; got != size {
			t.Errorf("pending bytes = %d, wire records = %d", got, size)
		}
		return nil
	})
	check := func(id uuid.UUID) {
		t.Helper()
		if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: id, ProbeSource: storage.ProbeSourceP2P}); err != nil {
			t.Fatal(err)
		}
	}
	placeholder, err := s.UpsertDiscoveredNode(ctx, address, storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := s.UpsertDiscoveredNode(ctx, "198.51.100.22:18189", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	check(placeholder.ID)
	if err := s.RecordPeerEdgeObservation(ctx, placeholder.ID, unknown.ID); err != nil {
		t.Fatal(err)
	}
	key := []byte{0x00, 0xaa}
	a, err := s.UpsertConfirmedNode(ctx, address, key, storage.DiscoverySourceP2P)
	if err != nil || a.ID != placeholder.ID {
		t.Fatalf("promotion = %+v, %v", a, err)
	}
	key[1] = 0xbb
	b, err := s.UpsertConfirmedNode(ctx, address, key, storage.DiscoverySourceP2P)
	if err != nil || b.ID == a.ID {
		t.Fatalf("distinct key at shared address = %+v, %v", b, err)
	}
	key[1] = 0xcc
	if err := s.flushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// Both confirmations have already left the queue. Resolving only by
	// address would now attribute every measurement to the same peer.
	check(a.ID)
	check(b.ID)
	if err := s.RecordPeerEdgeObservation(ctx, b.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.flushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || len(sent[0].Health) != 1 || len(sent[0].Edges) != 1 || len(sent[1].Health) != 2 || len(sent[1].Edges) != 1 {
		t.Fatalf("reports = %+v", sent)
	}
	if _, ok := sent[0].Health[0]["public_key"]; ok {
		t.Errorf("confirmation rewrote an earlier address-only check: %+v", sent[0])
	}
	for _, key := range []string{"from_public_key", "to_public_key"} {
		if _, ok := sent[0].Edges[0][key]; ok {
			t.Errorf("address-only edge should omit %s: %+v", key, sent[0])
		}
	}
	for i, want := range []string{"00aa", "00bb"} {
		if h := sent[1].Health[i]; h["address"] != address || h["public_key"] != want {
			t.Errorf("health check %d lost identity: %+v", i, h)
		}
	}
	if edge := sent[1].Edges[0]; edge["from_address"] != address || edge["to_address"] != address ||
		edge["from_public_key"] != "00bb" || edge["to_public_key"] != "00aa" {
		t.Errorf("shared endpoint edge lost identity: %+v", edge)
	}
}

func TestFlushLostAckKeepsFailedPrefixAndReportsOutstandingRecords(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.FlushBatchSize = 3
	lostAck := errors.New("acknowledgement lost after processing")
	started, release := make(chan struct{}), make(chan struct{})
	var requests [][]byte
	cfg.HTTPClient.Transport = reportTransport(func(body []byte) error {
		requests = append(requests, body)
		if len(requests) == 2 {
			close(started)
			<-release
			return lostAck
		}
		return nil
	})
	var s *Store
	var counts []int
	var results []bool
	cfg.OnFlushResult = func(success bool) {
		counts = append(counts, s.PendingRecordCount())
		results = append(results, success)
	}
	s = mustNewStore(t, cfg)
	a := enqueueNode(t, s, "198.51.100.10:18189")
	b := enqueueNode(t, s, "198.51.100.11:18189")
	enqueueNode(t, s, "198.51.100.12:18189")
	for _, source := range []storage.ProbeSource{storage.ProbeSourceGRPC, storage.ProbeSourceP2P} {
		if err := s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: a, ProbeSource: source}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.RecordPeerEdgeObservation(t.Context(), a, b); err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan error, 1)
	go func() { done <- s.flushOnce(t.Context()) }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("second request missing: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second request")
	}
	if got := s.PendingRecordCount(); got != 4 {
		t.Errorf("pending during second POST = %d, want 3 in flight plus 1 remaining", got)
	}
	// A node upsert would normally take precedence over pending health and
	// edges. A retry must still send the prior failed body first.
	enqueueNode(t, s, "198.51.100.13:18189")
	close(release)
	if err := <-done; !errors.Is(err, lostAck) {
		t.Fatalf("first flush = %v, want lost acknowledgement", err)
	}
	cfg.SelfAddresses[0] = "198.51.100.99:18189"
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 4 || !bytes.Equal(requests[1], requests[2]) {
		t.Fatalf("failed prefix changed on retry: %q", requests)
	}
	var tail reportWireRequest
	if err := json.Unmarshal(requests[3], &tail); err != nil {
		t.Fatal(err)
	}
	if len(tail.ConfirmedNodes) != 1 || tail.ConfirmedNodes[0].Address != "198.51.100.13:18189" ||
		len(tail.PeerEdges) != 1 || len(tail.HealthChecks) != 0 {
		t.Errorf("unacknowledged tail and concurrent arrival = %+v", tail)
	}
	if !slices.Equal(counts, []int{4, 5, 2, 0}) || !slices.Equal(results, []bool{true, false, true, true}) {
		t.Errorf("callback pending counts %v, results %v", counts, results)
	}
}

func TestFlushKeepsObservationIdentityAcrossSmallerRetryBatches(t *testing.T) {
	srv, captured := newCapturingReportServer()
	defer srv.Close()
	s := mustNewStore(t, testConfig(srv.URL))
	a := enqueueNode(t, s, "198.51.100.10:18189")
	b := enqueueNode(t, s, "198.51.100.11:18189")
	for range 2 {
		if err := s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: a, ProbeSource: storage.ProbeSourceP2P}); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordPeerEdgeObservation(t.Context(), a, b); err != nil {
			t.Fatal(err)
		}
	}
	captured.fail.Store(true)
	if err := s.flushOnce(t.Context()); err == nil {
		t.Fatal("expected initial failure")
	}
	want := captured.lastRequest()
	if len(want.HealthChecks) != 2 || len(want.PeerEdges) != 2 {
		t.Fatalf("incomplete original report: %+v", want)
	}
	captured.fail.Store(false)
	s.cfg.FlushBatchSize = 1 // no concurrent flushes or producers
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := captured.allRequests()[1:]
	if len(got) != 6 {
		t.Fatalf("retried in %d requests, want 6", len(got))
	}
	for i := range 2 {
		if nodes := got[i].ConfirmedNodes; len(nodes) != 1 || nodes[0] != want.ConfirmedNodes[i] {
			t.Errorf("confirmation %d changed on retry: %+v", i, nodes)
		}
		if checks := got[2+i].HealthChecks; len(checks) != 1 || checks[0] != want.HealthChecks[i] {
			t.Errorf("health event %d changed on retry: %+v", i, checks)
		}
		if edges := got[4+i].PeerEdges; len(edges) != 1 || edges[0] != want.PeerEdges[i] {
			t.Errorf("edge event %d changed on retry: %+v", i, edges)
		}
	}
}

func TestFlushAccountsForCentralRejectionsOnlyOnAcknowledgement(t *testing.T) {
	ctx := t.Context()
	cfg := testConfig("https://central.example")
	const partial = `{"confirmed_nodes_applied":1,"confirmed_nodes_rejected":1,"discovered_nodes_rejected":1,"health_checks_rejected":1,"peer_edges_rejected":1}`
	var logs strings.Builder
	cfg.Logf = func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) }
	var requests [][]byte
	cfg.HTTPClient.Transport = localEndpoint(func(req *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		requests = append(requests, raw)
		switch len(requests) {
		case 1:
			return localReply(http.StatusServiceUnavailable, partial)
		case 2:
			return localReply(http.StatusOK, partial)
		default:
			return localReply(http.StatusOK, `{"confirmed_nodes_applied":1}`)
		}
	})
	var results []bool
	var samples []DeliveryStats
	var s *Store
	cfg.OnFlushResult = func(success bool) {
		results = append(results, success)
		samples = append(samples, s.DeliveryStats())
	}
	s = mustNewStore(t, cfg)
	a := enqueueNode(t, s, "a:1")
	enqueueNode(t, s, "independent:2")
	b, err := s.UpsertDiscoveredNode(ctx, "b:3", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: a, ProbeSource: storage.ProbeSourceP2P}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPeerEdgeObservation(ctx, a, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.flushOnce(ctx); err == nil {
		t.Fatal("unacknowledged batch was treated as delivered")
	}
	enqueueNode(t, s, "new:4")
	if err := s.flushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 || !bytes.Equal(requests[0], requests[1]) || !bytes.Contains(requests[2], []byte("new:4")) {
		t.Fatalf("unexpected retries or blocked tail: %q", requests)
	}
	if !slices.Equal(results, []bool{false, true, true}) ||
		samples[0].Pending != 5 || samples[0].CentralRejected != 0 || !samples[0].LastSuccess.IsZero() ||
		samples[1].Pending != 1 || samples[1].CentralRejected != 4 || samples[1].LastSuccess.IsZero() ||
		samples[2].Pending != 0 || samples[2].PendingBytes != 0 || samples[2].CentralRejected != 4 || samples[2].Rejected != 0 {
		t.Fatalf("flush results = %v, stats = %+v", results, samples)
	}
	for _, field := range []string{"confirmed_nodes_rejected=1", "discovered_nodes_rejected=1", "health_checks_rejected=1", "peer_edges_rejected=1"} {
		if strings.Count(logs.String(), field) != 1 {
			t.Errorf("want one logged %s in %q", field, logs.String())
		}
	}
}

func TestFlushInvalidRejectionCountsCannotCorruptCounters(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	enqueueNode(t, s, "a:1")
	for _, body := range []string{`{"confirmed_nodes_rejected":-1}`, `{"health_checks_rejected":1}`} {
		s.cfg.HTTPClient.Transport = localEndpoint(func(*http.Request) (*http.Response, error) {
			return localReply(http.StatusOK, body)
		})
		if err := s.flushOnce(t.Context()); err == nil {
			t.Fatalf("accepted impossible counts in %s", body)
		}
		if d := s.DeliveryStats(); d.Pending != 1 || d.CentralRejected != 0 {
			t.Fatalf("invalid acknowledgement changed queue or counters: %+v", d)
		}
	}
}

func TestPingRepeatedFailuresDoNotRenewStartupGrace(t *testing.T) {
	srv, captured := newCapturingReportServer()
	defer srv.Close()
	s := mustNewStore(t, testConfig(srv.URL))
	captured.fail.Store(true)
	if err := s.flushOnce(t.Context()); err == nil {
		t.Fatal("expected initial failure")
	}
	if s.firstFlushAttempt.IsZero() {
		t.Fatal("first failed attempt did not start the grace period")
	}
	if err := s.Ping(t.Context()); err != nil {
		t.Fatalf("first failure should be within grace: %v", err)
	}
	s.firstFlushAttempt = time.Now().Add(-time.Hour)
	if err := s.flushOnce(t.Context()); err == nil {
		t.Fatal("expected repeated failure")
	}
	if err := s.Ping(t.Context()); err == nil || !strings.Contains(err.Error(), "no flush has ever succeeded") {
		t.Fatalf("Ping after repeated failures = %v, want stale report error", err)
	}
	captured.fail.Store(false)
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.LastSuccessfulFlushAt().IsZero() {
		t.Error("successful retry did not update health")
	}
	if err := s.Ping(t.Context()); err != nil {
		t.Fatalf("reporting recovered: %v", err)
	}
}
