package remotestore

import (
	"bytes"
	"encoding/json"
	"errors"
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
	a := enqueueNode(t, s, "198.51.100.10:18189")
	b := enqueueNode(t, s, "198.51.100.11:18189")

	height, tip, version, latency := int64(42), int64(43), "v1", 17
	rxt, c29, sha := 1.1, 2.2, 3.3
	signed := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	in := storage.HealthCheckInput{
		NodeID: a, ProbeSource: storage.ProbeSourceP2P, Reachable: true,
		Height: &height, ChainTipHeight: &tip, Version: &version, LatencyMS: &latency,
		RxtHashrate: &rxt, C29Hashrate: &c29, Sha3xHashrate: &sha, PeerIdentityUpdatedAt: &signed,
	}
	before := time.Now().UTC().Truncate(time.Microsecond)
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
	if len(legacy.Health) != 3 || legacy.Health[0].ProbeSource != "p2p" || !legacy.Health[0].Reachable ||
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
		Health []stamp `json:"health_checks"`
		Edges  []stamp `json:"peer_edges"`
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
		if ts := event.ObservedAt; ts.Location() != time.UTC || ts.Nanosecond()%1000 != 0 || ts.Before(before) || ts.After(after) {
			t.Errorf("observed_at = %s, want UTC enqueue time at microsecond precision", ts)
		}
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
		if checks := got[2+i].HealthChecks; len(checks) != 1 || checks[0].observation != want.HealthChecks[i].observation {
			t.Errorf("health event %d changed on retry: %+v", i, checks)
		}
		if edges := got[4+i].PeerEdges; len(edges) != 1 || edges[0] != want.PeerEdges[i] {
			t.Errorf("edge event %d changed on retry: %+v", i, edges)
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
