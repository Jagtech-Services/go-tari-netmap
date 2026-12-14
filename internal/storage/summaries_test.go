package storage

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func TestCollectorCountsMatchQueueFilters(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	if got, err := s.CollectorCounts(ctx); err != nil || got != (CollectorCounts{}) {
		t.Fatalf("empty collector counts = %+v, %v", got, err)
	}
	for i, tags := range []map[string]any{
		{"owner": " "}, {"pool_owned": true}, {"owner": 4}, {"pool_owned": "true"}, {"owner": ""},
	} {
		addr := fmt.Sprintf("confirmed-%d:1", i)
		if _, err := s.UpsertDiscoveredNode(ctx, addr, DiscoverySourceRegistry, tags, nil); err != nil {
			t.Fatal(err)
		}
		n, err := s.UpsertConfirmedNode(ctx, addr, []byte(addr), DiscoverySourceP2P)
		if err != nil {
			t.Fatal(err)
		}
		// A confirmed node must never contribute to either unconfirmed
		// queue, even with a full three-probe history.
		for range 3 {
			if err := s.RecordHealthCheck(ctx, HealthCheckInput{NodeID: n.ID, ProbeSource: ProbeSourceP2P}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, successes := range [][]bool{nil, {false, false}, {false, true, false}, {true, false, false, false}} {
		n, err := s.UpsertDiscoveredNode(ctx, fmt.Sprintf("unconfirmed-%d:1", i), DiscoverySourceP2P, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for j, reachable := range successes {
			source := []ProbeSource{ProbeSourceGRPC, ProbeSourceWalletHTTP, ProbeSourceP2P}[j%3]
			if err := s.RecordHealthCheck(ctx, HealthCheckInput{NodeID: n.ID, Reachable: reachable, ProbeSource: source}); err != nil {
				t.Fatal(err)
			}
		}
	}

	count := func(f NodeFilter) int {
		t.Helper()
		n, err := s.CountNodes(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	yes, no := true, false
	want := CollectorCounts{
		P2P:              count(NodeFilter{DiscoverySource: DiscoverySourceP2P}),
		Both:             count(NodeFilter{DiscoverySource: DiscoverySourceBoth}),
		Registry:         count(NodeFilter{DiscoverySource: DiscoverySourceRegistry}),
		ConfirmedOwned:   count(NodeFilter{Confirmed: &yes, Owned: &yes}),
		ConfirmedGeneric: count(NodeFilter{Confirmed: &yes, Owned: &no}),
		NeverContacted:   count(NodeFilter{Confirmed: &no, HasHealthChecks: &no}),
	}
	nodes, err := s.ListNodes(ctx, NodeFilter{Confirmed: &no, HasHealthChecks: &yes})
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		checks, err := s.GetNodeHistory(ctx, node.ID, 3)
		if err != nil {
			t.Fatal(err)
		}
		if IsLikelyDead(checks) {
			want.UnconfirmedLikelyDead++
		} else {
			want.UnconfirmedActive++
		}
	}
	if got, err := s.CollectorCounts(ctx); err != nil || got != want {
		t.Fatalf("collector counts = %+v, %v, want %+v", got, err, want)
	}
}

func TestDashboardBatchReadParity(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	n, err := s.UpsertDiscoveredNode(ctx, "busy:1", DiscoverySourceRegistry, map[string]any{"owner": "Alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := s.UpsertConfirmedNodeByPubKey(ctx, []byte("quiet"), DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.(*pgStore).pool.Exec(ctx, `
		INSERT INTO node_health (node_id, ts, reachable, probe_source, height)
		SELECT $1, now() - i * interval '1 minute', i % 2 = 0, 'grpc', i
		FROM generate_series(1, 40) i`, n.ID); err != nil {
		t.Fatal(err)
	}
	ids := []uuid.UUID{n.ID, quiet.ID, n.ID}
	nodes, err := s.GetNodes(ctx, ids)
	if err != nil || len(nodes) != 2 || !reflect.DeepEqual(nodes[n.ID], n) || !reflect.DeepEqual(nodes[quiet.ID], quiet) {
		t.Fatalf("batch identity read = %+v, %v", nodes, err)
	}
	if nodes, err := s.GetNodes(ctx, nil); err != nil || len(nodes) != 0 {
		t.Fatalf("empty batch = %+v, %v", nodes, err)
	}
	if nodes, err := s.GetNodes(ctx, []uuid.UUID{n.ID, uuid.Nil}); err != nil || len(nodes) != 1 || nodes[n.ID].ID != n.ID {
		t.Fatalf("sparse batch = %+v, %v", nodes, err)
	}
	if nodes, err := s.GetNodes(ctx, []uuid.UUID{uuid.Nil}); err != nil || len(nodes) != 0 {
		t.Fatalf("no surviving IDs = %+v, %v", nodes, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.GetNodes(cancelled, ids); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled batch lost its query error: %v", err)
	}
	for _, limit := range []int{1, 3, 0} {
		checks, err := s.GetNodeHistoryForNodes(ctx, ids, limit)
		if err != nil || len(checks) != 2 || checks[quiet.ID] == nil || len(checks[quiet.ID]) != 0 {
			t.Fatalf("limit %d: unexpected history batches %+v, %v", limit, checks, err)
		}
		want, err := s.GetNodeHistory(ctx, n.ID, limit)
		if err != nil || !reflect.DeepEqual(checks[n.ID], want) {
			t.Fatalf("limit %d: batch differs from GetNodeHistory: %v", limit, err)
		}
	}
}
