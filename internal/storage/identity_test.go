package storage

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type identityWrite func(context.Context) (Node, error)

// Hold the original row (or, for a first sighting, block inserts) while both
// writers enter PostgreSQL. Wait for the actual blocking chain instead of
// depending on sleeps between calls. Other packages use the same fixture
// database, so count only sessions blocked directly or indirectly by us.
func overlapIdentities(t *testing.T, store Store, id uuid.UUID, writes ...identityWrite) []Node {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	blocker, err := pgx.Connect(ctx, testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	tx, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if id == uuid.Nil {
		_, err = tx.Exec(ctx, "LOCK TABLE nodes IN SHARE MODE")
	} else {
		_, err = tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", id)
	}
	if err != nil {
		t.Fatal(err)
	}
	results := make([]Node, len(writes))
	errs := make([]error, len(writes))
	for i, write := range writes {
		wg.Add(1)
		go func() { defer wg.Done(); results[i], errs[i] = write(ctx) }()
		for {
			var waiters int
			err := store.(*pgStore).pool.QueryRow(ctx, `WITH RECURSIVE blocked(pid) AS (
                SELECT $1::int UNION SELECT a.pid FROM pg_stat_activity a
                JOIN blocked b ON b.pid=ANY(pg_blocking_pids(a.pid))
                WHERE a.datname=current_database()
            ) SELECT count(*)-1 FROM blocked`, int32(blocker.PgConn().PID())).Scan(&waiters)
			if err != nil {
				t.Fatal(err)
			}
			if waiters >= i+1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	return results
}

func TestIdentityConcurrentFirstDiscoveryAndPromotion(t *testing.T) {
	s := newTestStore(t)
	const address = "peer.example:18189"
	discover := func(ctx context.Context) (Node, error) {
		return s.UpsertDiscoveredNode(ctx, address, DiscoverySourceP2P, nil, nil)
	}
	pair := overlapIdentities(t, s, uuid.Nil, discover, discover)
	if pair[0].ID != pair[1].ID {
		t.Fatalf("two first discoveries: %v and %v", pair[0].ID, pair[1].ID)
	}
	alias, err := s.UpsertDiscoveredNode(t.Context(), "PEER.example:18189", DiscoverySourceP2P, nil, nil)
	if err != nil || alias.ID != pair[0].ID {
		t.Fatalf("case variant: %+v %v", alias, err)
	}
	confirm := func(key string) identityWrite {
		return func(ctx context.Context) (Node, error) {
			return s.UpsertConfirmedNode(ctx, address, []byte(key), DiscoverySourceP2P)
		}
	}
	pair = overlapIdentities(t, s, alias.ID, confirm("first"), confirm("next"))
	if pair[0].ID == pair[1].ID || pair[0].ID != alias.ID {
		t.Fatalf("different public keys reused a placeholder: %+v", pair)
	}
	for i, n := range pair {
		persisted, err := s.GetNode(t.Context(), n.ID)
		if err != nil || !bytes.Equal(persisted.PublicKey, n.PublicKey) {
			t.Fatalf("writer %d returned %x, persisted %x, err=%v", i, n.PublicKey, persisted.PublicKey, err)
		}
	}
	// Discovery and confirmation used to take row and alias locks in
	// opposite order and deadlock on an already confirmed endpoint.
	pair = overlapIdentities(t, s, pair[1].ID, discover, confirm("next"))
	if pair[0].ID != pair[1].ID {
		t.Fatal("reused address did not resolve to latest association")
	}
}

func TestIdentityConcurrentSameKeyDifferentAddresses(t *testing.T) {
	s := newTestStore(t)
	key := []byte("shared")
	pair := overlapIdentities(t, s, uuid.Nil, func(ctx context.Context) (Node, error) {
		return s.UpsertConfirmedNode(ctx, "a.invalid:1", key, DiscoverySourceP2P)
	}, func(ctx context.Context) (Node, error) {
		return s.UpsertConfirmedNodeByPubKey(ctx, key, DiscoverySourceP2P)
	})
	if pair[0].ID != pair[1].ID {
		t.Fatalf("key created twice: %+v", pair)
	}
}

func TestIdentityRetryClassification(t *testing.T) {
	s := newTestStore(t).(*pgStore)
	for _, tc := range []struct {
		err  error
		want int
	}{
		{errIdentityChanged, 3},
		{&pgconn.PgError{Code: "40P01"}, 3},
		{&pgconn.PgError{Code: "40001"}, 3},
		{&pgconn.PgError{Code: "23505", ConstraintName: "idx_nodes_public_key_unique"}, 3},
		{&pgconn.PgError{Code: "23505", ConstraintName: "other"}, 1},
		{ErrOwnerConflict, 1},
	} {
		n := 0
		_, err := s.identityTx(t.Context(), "peer:1", nil, func(tx pgx.Tx) (Node, error) { n++; return Node{}, tc.err })
		if !errors.Is(err, tc.err) || n != tc.want {
			t.Fatalf("err=%v after %d attempts, want %v after %d", err, n, tc.err, tc.want)
		}
	}
}

func TestIdentityMergePreservesApprovalAndRejectsOwnerConflict(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("known")
	known, err := s.UpsertConfirmedNode(ctx, "a.invalid:1", key, DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	label, owner := "Approved", "one"
	sub, err := s.CreatePendingSubmission(ctx, "alias.invalid:1", &label, &owner)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := s.UpsertDiscoveredNode(ctx, sub.Address, DiscoverySourceRegistry, map[string]any{"owner": owner, "pool_owned": true}, &label)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApprovePendingSubmission(ctx, sub.ID, alias.ID); err != nil {
		t.Fatal(err)
	}
	merged, err := s.UpsertConfirmedNode(ctx, alias.Address, key, DiscoverySourceP2P)
	if err != nil || merged.ID != known.ID || merged.DiscoverySource != DiscoverySourceBoth || merged.Tags["owner"] != owner || merged.Tags["pool_owned"] != true || merged.Label == nil || *merged.Label != label {
		t.Fatalf("merged=%+v err=%v", merged, err)
	}
	sub, err = s.GetPendingSubmission(ctx, sub.ID)
	if err != nil || sub.PromotedNodeID == nil || *sub.PromotedNodeID != known.ID {
		t.Fatalf("submission=%+v err=%v", sub, err)
	}
	if err := s.RecordHealthCheck(ctx, HealthCheckInput{NodeID: merged.ID, ProbeSource: ProbeSourceP2P, Reachable: true}); err != nil {
		t.Fatal(err)
	}
	seeds, err := s.ListSeedCandidates(ctx, DefaultSeedHealthWindow)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("candidates=%v err=%v", seeds, err)
	}
	conflict, err := s.UpsertDiscoveredNode(ctx, "different.invalid:1", DiscoverySourceRegistry, map[string]any{"owner": "two"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertConfirmedNode(ctx, conflict.Address, key, DiscoverySourceP2P); !errors.Is(err, ErrOwnerConflict) {
		t.Fatalf("conflict=%v", err)
	}
	for id, want := range map[uuid.UUID]string{known.ID: owner, conflict.ID: "two"} {
		n, err := s.GetNode(ctx, id)
		if err != nil || n.Tags["owner"] != want {
			t.Fatalf("owner mutated: %+v err=%v", n, err)
		}
	}
}

func TestIdentityMergePreservesDistinctReportedEdges(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("survivor")
	known, err := s.UpsertConfirmedNode(ctx, "primary:1", key, DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	alias, other := reportNodes(t, s)
	aliasNode, err := s.GetNode(ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	batch := uuid.New()
	var events []ReportEvent
	for _, pair := range [][2]uuid.UUID{{known.ID, other}, {alias, other}, {other, known.ID}, {other, alias}, {known.ID, alias}, {alias, known.ID}} {
		ev := ReportEvent{Collector: "satellite", ID: uuid.New(), BatchID: batch}
		events = append(events, ev)
		if inserted, err := s.RecordReportedEdge(ctx, ev, pair[0], pair[1]); err != nil || !inserted {
			t.Fatalf("edge: %v %v", inserted, err)
		}
	}
	if _, err := s.UpsertConfirmedNode(ctx, aliasNode.Address, key, DiscoverySourceP2P); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.(*pgStore).pool.QueryRow(ctx, `SELECT count(*) FROM peer_edge_observations e
        JOIN collector_event_receipts r ON e.id=r.observation_id WHERE e.from_node_id=$1 OR e.to_node_id=$1`, known.ID).Scan(&n); err != nil || n != len(events) {
		t.Fatalf("surviving edges=%d err=%v", n, err)
	}
	if wrote, err := s.RecordReportedEdge(ctx, events[1], known.ID, other); err != nil || wrote {
		t.Fatalf("alias replay wrote=%v err=%v", wrote, err)
	}
}
