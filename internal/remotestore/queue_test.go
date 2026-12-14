package remotestore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type localEndpoint func(*http.Request) (*http.Response, error)

func (handle localEndpoint) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	return handle(r)
}

func localReply(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestCapacityIncludesInFlightAndRejectsBeforeChangingState(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.MaxPendingRecords = 4
	started, release := make(chan struct{}), make(chan struct{})
	cfg.HTTPClient.Transport = reportTransport(func([]byte) error {
		close(started)
		<-release
		return nil
	})
	s := mustNewStore(t, cfg)
	ctx := t.Context()
	a := enqueueNode(t, s, "a:1")
	b, err := s.UpsertDiscoveredNode(ctx, "b:2", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: a, ProbeSource: storage.ProbeSourceP2P}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPeerEdgeObservation(ctx, a, b.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.flushOnce(ctx) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("flush did not start")
	}
	before := s.DeliveryStats()
	_, dErr := s.UpsertDiscoveredNode(ctx, "c:3", storage.DiscoverySourceP2P, nil, nil)
	_, cErr := s.UpsertConfirmedNode(ctx, b.Address, []byte("new"), storage.DiscoverySourceP2P)
	hErr := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: b.ID, ProbeSource: storage.ProbeSourceP2P})
	eErr := s.RecordPeerEdgeObservation(ctx, b.ID, a)
	after := s.DeliveryStats()
	close(release)
	for _, err := range []error{dErr, cErr, hErr, eErr} {
		if !errors.Is(err, ErrQueueFull) {
			t.Errorf("write when full = %v", err)
		}
	}
	if before.InFlight != 4 || before.Pending != 4 || before.PendingBytes == 0 || before.OldestAge <= 0 ||
		after.Rejected != 4 || after.Pending != 4 || after.PendingBytes != before.PendingBytes {
		t.Errorf("capacity failure changed queue, before=%+v after=%+v", before, after)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	n, _ := s.GetNode(ctx, b.ID)
	history, _ := s.GetNodeHistory(ctx, b.ID, 3)
	count, _ := s.CountNodes(ctx, storage.NodeFilter{})
	if len(n.PublicKey) != 0 || count != 2 || len(history) != 0 {
		t.Errorf("rejected writes changed graph: %+v count=%d history=%v", n, count, history)
	}
	if d := s.DeliveryStats(); d.Pending != 0 || d.PendingBytes != 0 || d.InFlight != 0 || d.OldestAge != 0 || d.Rejected != 4 || d.LastSuccess.IsZero() {
		t.Errorf("after acknowledgement: %+v", d)
	}
	enqueueNode(t, s, "c:3")
}

func TestQueueEncodedByteLimitAndInvalidRecord(t *testing.T) {
	cfg := testConfig("https://central.example")
	addr := "example<&>:1"
	// RFC3339Nano omits trailing zeroes. Allow six fractional digits at
	// admission, then check the exact serialized size of the queued record.
	buf, _ := json.Marshal(reportWireDiscoveredNode{Address: addr, ObservedAt: time.UnixMicro(1).UTC()})
	cfg.MaxPendingBytes = len(buf)
	s := mustNewStore(t, cfg)
	n, err := s.UpsertDiscoveredNode(t.Context(), addr, storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	buf, _ = json.Marshal(s.pendingDiscovered[0])
	if _, err := s.UpsertDiscoveredNode(t.Context(), "a", storage.DiscoverySourceP2P, nil, nil); !errors.Is(err, ErrQueueFull) {
		t.Errorf("accepted record over byte cap: %v", err)
	}
	invalid := math.NaN()
	if err := s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: n.ID, ProbeSource: storage.ProbeSourceP2P, RxtHashrate: &invalid}); err == nil || errors.Is(err, ErrQueueFull) {
		t.Errorf("unencodable record should fail validation, got %v", err)
	}
	if stats := s.DeliveryStats(); stats.Pending != 1 || stats.PendingBytes != len(buf) || stats.Rejected != 1 {
		t.Errorf("byte accounting = %+v", stats)
	}
}

func TestQueueExpiryOnRetryAndAdmission(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.MaxPendingRecords = 3
	var sent []reportWireRequest
	cfg.HTTPClient.Transport = reportTransport(func(body []byte) error {
		var req reportWireRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return err
		}
		sent = append(sent, req)
		if len(sent) == 1 {
			return errors.New("temporary outage")
		}
		return nil
	})
	s := mustNewStore(t, cfg)
	a := enqueueNode(t, s, "a:1")
	b := enqueueNode(t, s, "b:2")
	if err := s.RecordPeerEdgeObservation(t.Context(), a, b); err != nil {
		t.Fatal(err)
	}
	if err := s.flushOnce(t.Context()); err == nil {
		t.Fatal("expected failed acknowledgement")
	}
	// The first confirmed record ages out on admission. The second
	// expires just before retry, leaving only the edge in the old batch.
	s.pendingConfirmed[0].at = time.Now().Add(-DefaultMaxPendingAge)
	enqueueNode(t, s, "c:3")
	if stats := s.DeliveryStats(); stats.Expired != 1 || stats.Pending != 3 || stats.Rejected != 0 {
		t.Fatalf("after admission = %+v", stats)
	}
	s.pendingConfirmed[0].at = time.Now().Add(-DefaultMaxPendingAge)
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 3 || len(sent[1].ConfirmedNodes) != 0 || len(sent[1].PeerEdges) != 1 || sent[1].PeerEdges[0] != sent[0].PeerEdges[0] ||
		len(sent[2].ConfirmedNodes) != 1 || sent[2].ConfirmedNodes[0].Address != "c:3" {
		t.Fatalf("unexpected retry sequence: %+v", sent)
	}
	if stats := s.DeliveryStats(); stats.Expired != 2 || stats.Pending != 0 || stats.PendingBytes != 0 {
		t.Errorf("after drain = %+v", stats)
	}
}

func TestStaleHeartbeatAndBacklogFailPingWithoutCompletedFailure(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.HTTPClient.Transport = localEndpoint(func(*http.Request) (*http.Response, error) { return localReply(200, "{}") })
	s := mustNewStore(t, cfg)
	s.startedAt = time.Now().Add(-time.Hour)
	if err := s.Ping(t.Context()); err == nil {
		t.Error("heartbeat never attempted after startup grace")
	}
	s.lastFlushSuccess = time.Now()
	enqueueNode(t, s, "a:1")
	s.pendingConfirmed[0].at = time.Now().Add(-time.Hour)
	if err := s.Ping(t.Context()); err == nil {
		t.Error("recent partial acknowledgement masked a stalled backlog")
	}
	if err := s.flushOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(t.Context()); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	s.lastFlushSuccess = time.Now().Add(-time.Hour)
	if err := s.Ping(t.Context()); err == nil {
		t.Error("stale heartbeat remained healthy")
	}
	cfg.SelfAddresses = nil
	idle := mustNewStore(t, cfg)
	idle.startedAt = s.startedAt
	if err := idle.Ping(t.Context()); err != nil {
		t.Fatalf("idle store has no delivery obligation: %v", err)
	}
}

func TestCloseCountsAbandonedOnceAndRestartBeginsEmpty(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.HTTPClient.Transport = reportTransport(func([]byte) error { return errors.New("outage") })
	s := mustNewStore(t, cfg)
	enqueueNode(t, s, "a:1")
	for range 2 {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if d := s.DeliveryStats(); d.Abandoned != 1 || d.Pending != 0 || d.PendingBytes != 0 {
		t.Errorf("shutdown = %+v", d)
	}
	if d := mustNewStore(t, cfg).DeliveryStats(); d != (DeliveryStats{}) {
		t.Errorf("in-memory restart restored state unexpectedly: %+v", d)
	}
}

func TestRunRefreshesDuringBlockedPOSTAndBacksOffWriteBursts(t *testing.T) {
	cfg := testConfig("https://central.example")
	cfg.FlushBatchSize = 1
	cfg.CacheRefreshInterval = 10 * time.Millisecond
	var posts atomic.Int32
	var refreshes atomic.Int32
	started, release, failed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	cfg.OnFlushResult = func(ok bool) {
		if !ok {
			select {
			case failed <- struct{}{}:
			default:
			}
		}
	}
	cfg.HTTPClient.Transport = localEndpoint(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			refreshes.Add(1)
			return localReply(200, `{"candidates":[]}`)
		}
		if posts.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return localReply(503, "temporarily unavailable")
	})
	s := mustNewStore(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Run did not stop")
		}
	}()
	enqueueNode(t, s, "a:1")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("missing POST")
	}
	before := refreshes.Load()
	deadline := time.Now().Add(2 * time.Second)
	for refreshes.Load() < before+2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if refreshes.Load() < before+2 || s.DeliveryStats().LastSeedRefresh.IsZero() {
		t.Fatal("stalled POST blocked subsequent seed refreshes")
	}
	close(release)
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("missing failure")
	}
	for range 100 {
		enqueueNode(t, s, "b:2")
	}
	time.Sleep(50 * time.Millisecond) // first retry delay >= 500 ms
	if posts.Load() != 1 || s.PendingRecordCount() != 101 {
		t.Errorf("size trigger bypassed backoff, posts=%d pending=%d", posts.Load(), s.PendingRecordCount())
	}
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("backoff never retried")
	}
}

func TestCanceledProbeCannotEnterTheQueueOrHistory(t *testing.T) {
	s := mustNewStore(t, testConfig("https://central.example"))
	id := enqueueNode(t, s, "a:1")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: id, ProbeSource: storage.ProbeSourceP2P})
	h, _ := s.GetNodeHistory(t.Context(), id, 3)
	if !errors.Is(err, context.Canceled) || len(h) != 0 || s.PendingRecordCount() != 1 {
		t.Fatalf("canceled probe changed local state: err=%v history=%v pending=%d", err, h, s.PendingRecordCount())
	}
}
