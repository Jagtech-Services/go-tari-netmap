package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/remotestore"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type deliveryEndpoint struct {
	started chan struct{}
	release chan struct{}
}

func (e deliveryEndpoint) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{"candidates":[{"node_id":"11771f7e-2ded-4e20-a88c-1c1bfd4418ec","public_key":"ab","addresses":["198.51.100.22:18189"]}]}`
	if r.Method == http.MethodPost {
		defer r.Body.Close()
		close(e.started)
		select {
		case <-e.release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		body = `{"confirmed_nodes_rejected":1}`
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestDeliveryMetricsReadLiveQueueAndResponderUsesCentralAliases(t *testing.T) {
	m := mustTestResponderMetrics(t)
	e := deliveryEndpoint{make(chan struct{}), make(chan struct{})}
	s, err := remotestore.New(remotestore.Config{
		BaseURL: "https://central.example", APIKey: "unused", HTTPClient: &http.Client{Transport: e},
		MaxPendingRecords: 1, FlushBatchSize: 1, CacheRefreshInterval: time.Hour, FlushInterval: time.Hour,
		OnFlushResult: m.onReportFlushResult,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.registerDelivery(s)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(2 * time.Second)
	for s.DeliveryStats().LastSeedRefresh.IsZero() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err := s.UpsertConfirmedNode(ctx, "198.51.100.23:18189", []byte{0xab}, storage.DiscoverySourceP2P); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.started:
	case <-time.After(2 * time.Second):
		t.Fatal("POST did not start")
	}
	if _, err := s.UpsertDiscoveredNode(ctx, "198.51.100.24:18189", storage.DiscoverySourceP2P, nil, nil); !errors.Is(err, remotestore.ErrQueueFull) {
		t.Fatalf("queue capacity = %v", err)
	}
	responder := dbBackedResponder{store: s.SeedSnapshot(), logf: t.Logf, metrics: m}
	peers := responder.peerListProvider()
	if len(peers) != 1 || len(peers[0].Claims) != 1 || len(peers[0].Claims[0].Addresses) != 1 {
		t.Fatalf("responder included a locally observed alias or lost the published address: %+v", peers)
	}

	exposition := scrapeRegistry(t, m.registry)
	check := func(names ...string) {
		t.Helper()
		for _, name := range names {
			if !strings.Contains(exposition, "\nnetmap_mainnet_p2p_responder_"+name+"\n") {
				t.Errorf("expected live metric %q", name)
			}
		}
	}
	check("report_pending_records 1", "report_in_flight_records 1", "report_rejected_records_total 1",
		"report_last_successful_flush_timestamp_seconds 0", "report_central_rejected_records_total 0",
		`report_discarded_records_total{reason="expired"} 0`, `report_discarded_records_total{reason="shutdown"} 0`)
	for _, name := range []string{"report_pending_bytes", "report_oldest_pending_age_seconds", "seed_last_successful_refresh_timestamp_seconds"} {
		prefix := "\nnetmap_mainnet_p2p_responder_" + name + " "
		if !strings.Contains(exposition, prefix) || strings.Contains(exposition, prefix+"0\n") {
			t.Errorf("missing or zero live metric %s", name)
		}
	}
	close(e.release)
	deadline = time.Now().Add(2 * time.Second)
	for s.LastSuccessfulFlushAt().IsZero() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	exposition = scrapeRegistry(t, m.registry)
	check("report_pending_records 0", "report_pending_bytes 0", "report_in_flight_records 0", "report_oldest_pending_age_seconds 0",
		"report_central_rejected_records_total 1", "report_rejected_records_total 1")
}
