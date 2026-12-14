package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func checkReportCounts(t *testing.T, url, body string, status int, want map[string]int) {
	t.Helper()
	resp := doCollectorReportRequest(t, url, testCollectorAPIKey, body)
	defer resp.Body.Close()
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status {
		t.Fatalf("status %d, want %d: %v", resp.StatusCode, status, got)
	}
	for field, count := range want {
		if got[field] != float64(count) {
			t.Errorf("%s = %v, want %d in %v", field, got[field], count, got)
		}
	}
}

func TestCollectorReportLegacyRepeatedTargets(t *testing.T) {
	srv, store := newTestServer(t, nil)
	const body = `{
      "health_checks":[
        {"address":"198.51.100.2:18189","probe_source":"grpc","reachable":false},
        {"address":"198.51.100.2:18189","probe_source":"p2p","reachable":true}],
      "peer_edges":[
        {"from_address":"198.51.100.2:18189","to_address":"198.51.100.3:18189"},
        {"from_address":"198.51.100.2:18189","to_address":"198.51.100.3:18189"}]}`
	checkReportCounts(t, srv.URL, body, http.StatusOK, map[string]int{"health_checks_applied": 2, "peer_edges_applied": 2})
	checkReportCounts(t, srv.URL, body, http.StatusOK, map[string]int{"health_checks_applied": 0, "peer_edges_applied": 0, "health_checks_duplicate": 2, "peer_edges_duplicate": 2})
	nodes, err := store.ListNodes(t.Context(), storage.NodeFilter{})
	if err != nil || len(nodes) != 2 {
		t.Fatalf("nodes=%v err=%v", nodes, err)
	}
	h, err := store.GetNodeHistory(t.Context(), nodes[0].ID, 10)
	if err != nil || len(h) != 2 || h[0].ProbeSource != storage.ProbeSourceP2P || !h[0].Reachable || h[1].ProbeSource != storage.ProbeSourceGRPC || h[1].Reachable {
		t.Fatalf("history=%+v err=%v", h, err)
	}
}

func TestCollectorReportReshuffledObservations(t *testing.T) {
	srv, store := newTestServer(t, nil)
	ctx := t.Context()
	const addr = "198.51.100.2:18189"
	n, err := store.UpsertDiscoveredNode(ctx, addr, storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: n.ID, ProbeSource: storage.ProbeSourceP2P}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	health := func(id uuid.UUID) string {
		return fmt.Sprintf(`{"address":%q,"probe_source":"p2p","reachable":true,"observed_at":%q,"event_id":%q}`, addr, old.Format(time.RFC3339Nano), id)
	}
	id := uuid.New()
	edge := fmt.Sprintf(`{"from_address":%q,"to_address":"198.51.100.3:18189","observed_at":%q,"event_id":%q}`, addr, old.Format(time.RFC3339Nano), id)
	// Identical event IDs in different measurement kinds do not conflict.
	checkReportCounts(t, srv.URL, `{"health_checks":[`+health(id)+`],"peer_edges":[`+edge+`]}`, 200, map[string]int{"health_checks_applied": 1, "peer_edges_applied": 1})
	// A fresh identical measurement and a replay of the first one in a new order.
	checkReportCounts(t, srv.URL, `{"peer_edges":[`+edge+`],"health_checks":[`+health(uuid.New())+","+health(id)+`]}`, 200, map[string]int{"health_checks_applied": 1, "health_checks_duplicate": 1, "peer_edges_applied": 0, "peer_edges_duplicate": 1})
	h, err := store.GetNodeHistory(ctx, n.ID, 10)
	if err != nil || len(h) != 3 || h[0].Reachable || !h[1].Timestamp.Equal(old) || !h[2].Timestamp.Equal(old) {
		t.Fatalf("history=%+v err=%v", h, err)
	}
	db, err := pgx.Connect(ctx, testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	var count int
	var observed, received time.Time
	err = db.QueryRow(ctx, `SELECT count(*),min(e.observed_at),min(r.received_at)
        FROM peer_edge_observations e JOIN collector_event_receipts r ON r.observation_id=e.id
        WHERE r.kind='edge' AND r.event_id=$1`, id).Scan(&count, &observed, &received)
	if err != nil || count != 1 || !observed.Equal(old) || !received.After(observed) {
		t.Fatalf("edge count=%d observation=%v receipt=%v err=%v", count, observed, received, err)
	}
}

func TestCollectorReportRejectsIncompleteEventsBeforeWriting(t *testing.T) {
	srv, store := newTestServer(t, nil)
	for _, fields := range []string{
		`"event_id":"b6ca4200-f804-4471-9b55-5122103456d0"`,
		`"observed_at":"2025-01-05T00:00:00Z"`,
		`"event_id":"00000000-0000-0000-0000-000000000000","observed_at":"2025-01-05T00:00:00Z"`,
	} {
		body := `{"health_checks":[{"address":"198.51.100.2:18189","probe_source":"p2p","reachable":true}],"peer_edges":[{"from_address":"198.51.100.2:18189","to_address":"198.51.100.3:18189",` + fields + `}]}`
		checkReportCounts(t, srv.URL, body, 400, map[string]int{"health_checks_rejected": 1, "peer_edges_rejected": 1})
	}
	nodes, err := store.ListNodes(t.Context(), storage.NodeFilter{})
	if err != nil || len(nodes) != 0 {
		t.Fatalf("nodes=%v err=%v", nodes, err)
	}
}
