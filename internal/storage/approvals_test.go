package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Force a constraint error on the second write of each transaction. The
// fixture holds the cross-package database lock until cleanup is complete.
func failApprovalWrite(t *testing.T, s Store, table, check string) {
	t.Helper()
	pool := s.(*pgStore).pool
	if _, err := pool.Exec(t.Context(), "ALTER TABLE "+table+" ADD CONSTRAINT test_abort_approval CHECK ("+check+") NOT VALID"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := pool.Exec(ctx, "ALTER TABLE "+table+" DROP CONSTRAINT test_abort_approval"); err != nil {
			t.Error(err)
		}
	})
}

func TestFinalizeRegistrationRollsBackOptIn(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const address = "198.51.100.86:18189"
	expected, err := s.CreatePendingSubmission(ctx, address, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	failApprovalWrite(t, s, "pending_submissions", "status <> 'approved'")
	if _, _, err := s.FinalizeRegistration(ctx, expected); err == nil || !strings.Contains(err.Error(), "test_abort_approval") {
		t.Fatalf("want fixture failure: %v", err)
	}
	after, err := s.GetPendingSubmission(ctx, expected.ID)
	if err != nil || after.Status != SubmissionStatusPending || after.PromotedNodeID != nil {
		t.Fatalf("decision=%+v err=%v", after, err)
	}
	nodes, err := s.ListNodes(ctx, NodeFilter{})
	if err != nil || len(nodes) != 0 {
		t.Fatalf("rolled-back nodes=%+v err=%v", nodes, err)
	}
}

func TestFinalizeWalletRollsBackDecision(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const host = "198.51.100.86"
	n, err := s.UpsertDiscoveredNode(ctx, host+":18189", DiscoverySourceRegistry, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := s.CreatePendingWalletSubmission(ctx, host, 9000)
	if err != nil {
		t.Fatal(err)
	}
	failApprovalWrite(t, s, "nodes", "wallet_http_port IS NULL")
	if _, _, err := s.FinalizeWalletRegistration(ctx, expected, n, WalletProbeOutcome{}); err == nil || !strings.Contains(err.Error(), "test_abort_approval") {
		t.Fatalf("want fixture failure: %v", err)
	}
	after, err := s.GetPendingWalletSubmission(ctx, expected.ID)
	if err != nil || after.Status != SubmissionStatusPending || after.PromotedNodeID != nil || after.ProbeSucceeded != nil {
		t.Fatalf("decision=%+v err=%v", after, err)
	}
	got, err := s.GetNode(ctx, n.ID)
	if err != nil || got.WalletHTTPPort != nil || got.WalletHTTPHost != nil {
		t.Fatalf("active endpoint=%+v err=%v", got, err)
	}
}

func TestWalletApprovalSurvivesMergeAndChecksVersion(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("identity")
	primary, err := s.UpsertConfirmedNode(ctx, "198.51.100.10:18189", key, DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	const host = "198.51.100.11"
	alias, err := s.UpsertDiscoveredNode(ctx, host+":18189", DiscoverySourceRegistry, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := s.CreatePendingWalletSubmission(ctx, host, 9234)
	if err != nil {
		t.Fatal(err)
	}
	got, approved, err := s.FinalizeWalletRegistration(ctx, sub, alias, WalletProbeOutcome{IsSynced: true})
	if err != nil || approved.ReviewedAt == nil || approved.ProbeCheckedAt == nil || approved.ProbeSucceeded == nil || !*approved.ProbeSucceeded {
		t.Fatalf("approved=%+v err=%v", approved, err)
	}
	if _, _, err := s.FinalizeWalletRegistration(ctx, sub, got, WalletProbeOutcome{}); !errors.Is(err, ErrSubmissionChanged) {
		t.Fatalf("duplicate decision: %v", err)
	}
	if err := s.RejectPendingWalletSubmission(ctx, sub.ID, nil); !errors.Is(err, ErrSubmissionChanged) {
		t.Fatalf("late rejection: %v", err)
	}
	merged, err := s.UpsertConfirmedNode(ctx, alias.Address, key, DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint, ok := merged.WalletEndpoint(); !ok || endpoint != host+":9234" || merged.ID != primary.ID {
		t.Fatalf("endpoint=%s merged=%+v", endpoint, merged)
	}
	after, err := s.GetPendingWalletSubmission(ctx, sub.ID)
	if err != nil || after.PromotedNodeID == nil || *after.PromotedNodeID != primary.ID {
		t.Fatalf("submission=%+v err=%v", after, err)
	}
	// Explicit configuration is also bound to the named alias. A
	// port-only write from an old client still resolves to the primary.
	if ok, err := s.SetNodeWalletHTTPPortByAddress(ctx, alias.Address, 9555); err != nil || !ok {
		t.Fatalf("configure: %v %v", ok, err)
	}
	got, err = s.GetNode(ctx, primary.ID)
	if target, ok := got.WalletEndpoint(); err != nil || !ok || target != host+":9555" {
		t.Fatalf("configured target=%s err=%v", target, err)
	}
	port := 9999
	if err := s.SetNodeWalletHTTPPort(ctx, primary.ID, &port); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetNode(ctx, primary.ID)
	if target, ok := got.WalletEndpoint(); err != nil || !ok || target != "198.51.100.10:9999" {
		t.Fatalf("legacy target=%s err=%v", target, err)
	}
}

func TestFinalizeRegistrationCannotBeOverwritten(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	sub, err := s.CreatePendingSubmission(ctx, "198.51.100.32:18189", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, after, err := s.FinalizeRegistration(ctx, sub)
	if err != nil || after.ReviewedAt == nil || after.PromotedNodeID == nil || *after.PromotedNodeID != n.ID {
		t.Fatalf("decision=%+v err=%v", after, err)
	}
	if err := s.RejectPendingSubmission(ctx, sub.ID, nil); !errors.Is(err, ErrSubmissionChanged) {
		t.Fatalf("late rejection: %v", err)
	}
	if _, _, err := s.FinalizeRegistration(ctx, sub); !errors.Is(err, ErrSubmissionChanged) {
		t.Fatalf("duplicate decision: %v", err)
	}
	if public, err := s.IsAddressPubliclyOptedIn(ctx, sub.Address); err != nil || !public {
		t.Fatalf("public=%v err=%v", public, err)
	}
}
