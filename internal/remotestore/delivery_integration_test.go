package remotestore

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Jagtech-Services/go-tari-netmap/internal/adminauth"
	"github.com/Jagtech-Services/go-tari-netmap/internal/api"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// All HTTP goes through this in-process transport. No connections to a daemon.
type deliveryRoundTrip func(*http.Request) (*http.Response, error)

func (rt deliveryRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	return rt(req)
}

func requireDeliveryOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const deliveryNodeAddress = "198.51.100.21:18189"

// Server, client and Postgres all use the application's real write paths.
func newDeliveryPair(t *testing.T, loseFirstAck bool) (*Store, storage.Store, storage.Node) {
	t.Helper()
	central := newTestCentralStore(t)
	cfg := testConfig("https://central.example.invalid")
	collectors := map[string]api.CollectorConfig{
		cfg.CollectorName: {APIKey: cfg.APIKey, SelfAddresses: cfg.SelfAddresses},
	}
	router := api.NewRouter(t.Context(), central, nil, nil, nil, true, adminauth.Credentials{}, collectors,
		api.DefaultStatsCacheTTL, api.DefaultDirectoryCacheTTL, api.DefaultExtendedMapCacheTTL)
	cfg.HTTPClient.Transport = deliveryRoundTrip(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("report HTTP %d, %s", rec.Code, rec.Body.String())
		}
		if loseFirstAck {
			loseFirstAck = false
			return nil, errors.New("simulated lost acknowledgement after apply")
		}
		return rec.Result(), nil
	})
	s := mustNewStore(t, cfg)
	n, err := central.UpsertConfirmedNode(t.Context(), deliveryNodeAddress, bytes.Repeat([]byte{0x21}, 32), storage.DiscoverySourceRegistry)
	requireDeliveryOK(t, err)
	return s, central, n
}

func queueDeliveryHealth(t *testing.T, s *Store, n storage.Node, source storage.ProbeSource, ok bool) {
	t.Helper()
	local, err := s.UpsertConfirmedNode(t.Context(), n.Address, n.PublicKey, storage.DiscoverySourceP2P)
	requireDeliveryOK(t, err)
	requireDeliveryOK(t, s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: local.ID, Reachable: ok, ProbeSource: source}))
}

func TestDeliveryTwoTransports(t *testing.T) {
	s, central, n := newDeliveryPair(t, false)
	local, err := s.UpsertDiscoveredNode(t.Context(), n.Address, storage.DiscoverySourceP2P, nil, nil)
	requireDeliveryOK(t, err)
	requireDeliveryOK(t, s.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: local.ID, ProbeSource: storage.ProbeSourceGRPC, Reachable: false}))
	queueDeliveryHealth(t, s, n, storage.ProbeSourceP2P, true)
	requireDeliveryOK(t, s.flushOnce(t.Context()))
	h, err := central.GetNodeHistory(t.Context(), n.ID, 10)
	requireDeliveryOK(t, err)
	candidates, err := central.ListSeedCandidates(t.Context(), storage.DefaultSeedHealthWindow)
	requireDeliveryOK(t, err)
	if len(h) != 2 || len(candidates) != 1 {
		t.Errorf("gRPC failure followed by P2P success, saved %d of 2 checks, %d of 1 eligible seeds", len(h), len(candidates))
	}
}

func TestDeliveryLostAckWithNewObservation(t *testing.T) {
	s, central, n := newDeliveryPair(t, true)
	queueDeliveryHealth(t, s, n, storage.ProbeSourceP2P, true)
	if err := s.flushOnce(t.Context()); err == nil {
		t.Fatal("expected simulated lost acknowledgement")
	}
	_, err := s.UpsertDiscoveredNode(t.Context(), "198.51.100.45:18189", storage.DiscoverySourceP2P, nil, nil)
	requireDeliveryOK(t, err)
	requireDeliveryOK(t, s.flushOnce(t.Context()))
	h, err := central.GetNodeHistory(t.Context(), n.ID, 10)
	requireDeliveryOK(t, err)
	if len(h) != 1 {
		t.Errorf("one check plus a lost acknowledgement and unrelated discovery produced %d persisted health rows", len(h))
	}
}

func TestDeliveryIndependentIdenticalObservations(t *testing.T) {
	s, central, n := newDeliveryPair(t, false)
	for i := 0; i < 2; i++ {
		queueDeliveryHealth(t, s, n, storage.ProbeSourceP2P, true)
		requireDeliveryOK(t, s.flushOnce(t.Context()))
	}
	h, err := central.GetNodeHistory(t.Context(), n.ID, 10)
	requireDeliveryOK(t, err)
	if len(h) != 2 {
		t.Errorf("two distinct successfully acknowledged flushes with unchanged measurements produced %d persisted health rows", len(h))
	}
}

func TestDeliveryDelayedObservation(t *testing.T) {
	s, central, n := newDeliveryPair(t, false)
	queueDeliveryHealth(t, s, n, storage.ProbeSourceP2P, true)
	// A newer direct failure occurs during delayed report delivery.
	requireDeliveryOK(t, central.RecordHealthCheck(t.Context(), storage.HealthCheckInput{NodeID: n.ID, ProbeSource: storage.ProbeSourceP2P, Reachable: false}))
	requireDeliveryOK(t, s.flushOnce(t.Context()))
	h, err := central.GetLatestHealthCheck(t.Context(), n.ID, storage.ProbeSourceP2P)
	requireDeliveryOK(t, err)
	if h == nil || h.Reachable {
		t.Errorf("older buffered success superseded newer direct failure, latest=%+v", h)
	}
}
