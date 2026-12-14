package storage

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func reportNodes(t *testing.T, s Store) (uuid.UUID, uuid.UUID) {
	t.Helper()
	add := func(addr string) uuid.UUID {
		n, err := s.UpsertDiscoveredNode(t.Context(), addr, DiscoverySourceP2P, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return n.ID
	}
	return add("198.51.100.8:18189"), add("198.51.100.9:18189")
}

func TestReportReceiptsConcurrentWriters(t *testing.T) {
	ctx := t.Context()
	s := newTestStore(t)
	from, to := reportNodes(t, s)
	batch, id := uuid.New(), uuid.New()
	in := HealthCheckInput{NodeID: from, ProbeSource: ProbeSourceP2P, Reachable: true}
	direct := HealthCheckInput{NodeID: to, ProbeSource: ProbeSourceGRPC, ReportBatchID: &batch}
	var wg sync.WaitGroup
	var checks, edges atomic.Int32
	start := make(chan struct{})
	for _, name := range []string{"one", "two"} {
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ev := ReportEvent{ID: id, BatchID: batch, Collector: name}
				if wrote, err := s.RecordReportedHealth(ctx, ev, in); err != nil {
					t.Error(err)
				} else if wrote {
					checks.Add(1)
				}
				if wrote, err := s.RecordReportedEdge(ctx, ev, from, to); err != nil {
					t.Error(err)
				} else if wrote {
					edges.Add(1)
				}
				if err := s.RecordHealthCheck(ctx, direct); err != nil {
					t.Error(err)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if checks.Load() != 2 || edges.Load() != 2 {
		t.Fatalf("want a check and edge per collector, got %d checks, %d edges", checks.Load(), edges.Load())
	}
	var healthN, edgeN, directN int
	err := s.(*pgStore).pool.QueryRow(ctx, `SELECT
      (SELECT count(*) FROM node_health WHERE node_id=$1),
      (SELECT count(*) FROM peer_edge_observations WHERE from_node_id=$1),
      (SELECT count(*) FROM node_health WHERE node_id=$2)`, from, to).Scan(&healthN, &edgeN, &directN)
	if err != nil || healthN != 2 || edgeN != 2 || directN != 1 {
		t.Fatalf("health=%d edges=%d direct=%d err=%v", healthN, edgeN, directN, err)
	}
}

func TestReportReceiptRollsBackAndClampsFutureTime(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	from, to := reportNodes(t, s)
	future := time.Now().Add(24 * time.Hour)
	ev := ReportEvent{ID: uuid.New(), BatchID: uuid.New(), Collector: "one", ObservedAt: &future}
	in := HealthCheckInput{NodeID: uuid.New(), ProbeSource: ProbeSourceGRPC}
	if _, err := s.RecordReportedHealth(ctx, ev, in); err == nil {
		t.Fatal("expected missing node to fail")
	}
	if _, err := s.RecordReportedEdge(ctx, ev, from, in.NodeID); err == nil {
		t.Fatal("expected missing endpoint to fail")
	}
	in.NodeID = from
	if wrote, err := s.RecordReportedHealth(ctx, ev, in); err != nil || !wrote {
		t.Fatalf("retry health: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := s.RecordReportedEdge(ctx, ev, from, to); err != nil || !wrote {
		t.Fatalf("retry edge: wrote=%v err=%v", wrote, err)
	}
	var n int
	err := s.(*pgStore).pool.QueryRow(ctx, `SELECT count(*) FROM collector_event_receipts r
      LEFT JOIN node_health h ON r.kind='health' AND h.id=r.observation_id
      LEFT JOIN peer_edge_observations e ON r.kind='edge' AND e.id=r.observation_id
      WHERE r.event_id=$1 AND r.received_at=COALESCE(h.ts,e.observed_at) AND r.received_at<=now()`, ev.ID).Scan(&n)
	if err != nil || n != 2 {
		t.Fatalf("observations using receipt time=%d err=%v", n, err)
	}
}

func TestReportLegacyRowsSurviveReceiverUpgrade(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	from, to := reportNodes(t, s)
	ev := ReportEvent{ID: uuid.New(), BatchID: uuid.New(), Collector: "one"}
	// Simulate the old receiver committing the report before losing the ACK.
	_, err := s.(*pgStore).pool.Exec(ctx, `INSERT INTO node_health
      (node_id,ts,reachable,probe_source,reported_by_collector,report_batch_id)
      VALUES ($1,now(),true,'p2p',$2,$3)`, from, ev.Collector, ev.BatchID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPeerEdgeObservation(ctx, from, to, PeerEdgeReportMeta{ReportedByCollector: ev.Collector, ReportBatchID: &ev.BatchID}); err != nil {
		t.Fatal(err)
	}
	if wrote, err := s.RecordReportedHealth(ctx, ev, HealthCheckInput{NodeID: from, ProbeSource: ProbeSourceP2P, Reachable: true}); err != nil || wrote {
		t.Fatalf("legacy health: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := s.RecordReportedEdge(ctx, ev, from, to); err != nil || wrote {
		t.Fatalf("legacy edge: wrote=%v err=%v", wrote, err)
	}
}

func TestReportReceiptRetentionIsBasedOnReceiptTime(t *testing.T) {
	ctx := t.Context()
	s := newTestStore(t)
	pool := s.(*pgStore).pool
	_, err := pool.Exec(ctx, `INSERT INTO collector_event_receipts (collector,kind,event_id,received_at)
        SELECT 'one','health',gen_random_uuid(),now() - n*interval '1 day' FROM generate_series(30,35) n`)
	if err != nil {
		t.Fatal(err)
	}
	// Three small batches leave the recent receipt in place.
	before := time.Now().Add(-ReportReceiptRetention).Add(time.Minute)
	n, err := s.PruneReportReceipts(ctx, before, 2)
	if err != nil || n != 5 {
		t.Fatalf("deleted=%d err=%v", n, err)
	}
	var remaining int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM collector_event_receipts WHERE received_at>=$1", before).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("recent receipts=%d err=%v", remaining, err)
	}
}
