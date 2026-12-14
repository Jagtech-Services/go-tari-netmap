package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func reportedNode(t *testing.T, s Store, address, key string, at time.Time) Node {
	t.Helper()
	node, err := s.UpsertReportedNode(t.Context(), address, []byte(key), &at)
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func reportedAddress(t *testing.T, s Store, node Node, address string) NodeAddress {
	t.Helper()
	aliases, err := s.ListNodeAddresses(t.Context(), node.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range aliases {
		if alias.Address == address {
			return alias
		}
	}
	t.Fatalf("node %s lacks alias %q in %+v", node.ID, address, aliases)
	return NodeAddress{}
}

func TestReportedNodeDelayedFirstDeliveryAndRetry(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const reused = "reused.invalid:18189"
	early := time.Date(2025, 1, 2, 3, 4, 5, 123456000, time.UTC)
	later := early.Add(time.Hour)

	// Reports from two different satellites arrive in reverse order.
	current := reportedNode(t, s, reused, "current", later)
	old := reportedNode(t, s, reused, "old", early)
	if old.ID == current.ID || old.DiscoverySource != DiscoverySourceP2P || !old.FirstSeen.Equal(early) || !old.LastSeen.Equal(early) {
		t.Fatalf("delayed first confirmation: %+v", old)
	}
	if a := reportedAddress(t, s, old, reused); !a.FirstSeen.Equal(early) || !a.LastSeen.Equal(early) {
		t.Fatalf("delayed alias: %+v", a)
	}
	// A newer sighting of the old key *elsewhere* must be independent
	// of the time that key was seen at the reused address.
	elsewhere := later.Add(time.Hour)
	other := reportedNode(t, s, "other.invalid:18189", "old", elsewhere)
	replay := reportedNode(t, s, reused, "old", early)
	if other.ID != old.ID || replay.ID != old.ID || !replay.LastSeen.Equal(elsewhere) {
		t.Fatalf("canonical recency after replay: %+v", replay)
	}
	if a := reportedAddress(t, s, old, reused); !a.LastSeen.Equal(early) {
		t.Fatalf("replay refreshed the old association: %+v", a)
	}
	// Resolving an old address-only observation leaves the current
	// association's time intact as well.
	resolved := reportedNode(t, s, reused, "", early)
	if resolved.ID != current.ID || !resolved.LastSeen.Equal(later) || !reportedAddress(t, s, resolved, reused).LastSeen.Equal(later) {
		t.Fatalf("address after replay: %+v", resolved)
	}
	lookup, err := s.GetReportedNode(ctx, reused, []byte("old"))
	if err != nil || lookup.ID != old.ID || !lookup.LastSeen.Equal(elsewhere) || !reportedAddress(t, s, old, reused).LastSeen.Equal(early) {
		t.Fatalf("read-only lookup: %+v err=%v", lookup, err)
	}
	if _, err := s.GetReportedNode(ctx, "unrelated.invalid:18189", []byte("old")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown address of known key: %v", err)
	}
	for _, key := range []string{"", "unknown"} {
		if _, err := s.GetReportedNode(ctx, reused, []byte(key)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("lookup %q: %v", key, err)
		}
	}
}

func TestReportedNodeLostACKAfterDirectReassignment(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const address = "shared.invalid:18189"
	old := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	original := reportedNode(t, s, address, "before", old)
	current, err := s.UpsertConfirmedNode(ctx, address, []byte("after"), DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	retry := reportedNode(t, s, address, "before", old)
	if retry.ID != original.ID || !retry.LastSeen.Equal(old) {
		t.Fatalf("lost-ACK retry: %+v", retry)
	}
	// The live collector heartbeat still resolves the current association.
	self, err := s.UpsertDiscoveredNode(ctx, address, DiscoverySourceP2P, map[string]any{"role": "collector"}, nil)
	if err != nil || self.ID != current.ID || self.Tags["role"] != "collector" {
		t.Fatalf("self identity: %+v err=%v", self, err)
	}
	alias := reportedAddress(t, s, self, address)
	replay := reportedNode(t, s, address, "", old)
	if replay.ID != self.ID || !replay.LastSeen.Equal(self.LastSeen) || !reportedAddress(t, s, self, address).LastSeen.Equal(alias.LastSeen) {
		t.Fatalf("stale discovery changed the live heartbeat: %+v", replay)
	}
}

func TestReportedNodeWaitsForNewerRegistration(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const address = "alias.invalid:18189"
	early := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Hour)
	beforeApproval := early.Add(time.Hour)
	placeholder := reportedNode(t, s, address, "", early)
	known := reportedNode(t, s, "primary.invalid:18189", "known", early)
	owner := "new owner"
	sub, err := s.CreatePendingSubmission(ctx, address, nil, &owner)
	if err != nil {
		t.Fatal(err)
	}
	// Both writers enter the database before the first can commit.
	pair := overlapIdentities(t, s, placeholder.ID, func(ctx context.Context) (Node, error) {
		node, _, err := s.FinalizeRegistration(ctx, sub)
		return node, err
	}, func(ctx context.Context) (Node, error) {
		return s.UpsertReportedNode(ctx, address, known.PublicKey, &beforeApproval)
	})
	if pair[0].ID != placeholder.ID || pair[1].ID != known.ID || pair[1].Tags["owner"] != nil || pair[1].DiscoverySource != DiscoverySourceP2P {
		t.Fatalf("delayed merge took over the registration: %+v", pair)
	}
	if stale := reportedNode(t, s, address, "unseen", beforeApproval); stale.ID == placeholder.ID || stale.Tags["owner"] != nil {
		t.Fatalf("delayed first sighting took over the registration: %+v", stale)
	}
	n, err := s.GetNode(ctx, placeholder.ID)
	if err != nil || n.PublicKey != nil || n.Tags["owner"] != owner || !n.LastSeen.Equal(pair[0].LastSeen) {
		t.Fatalf("registration changed: %+v err=%v", n, err)
	}
	// A current confirmation still merges, including the approval FK.
	merged, err := s.UpsertReportedNode(ctx, address, known.PublicKey, nil)
	if err != nil || merged.ID != known.ID || merged.Tags["owner"] != owner || merged.DiscoverySource != DiscoverySourceBoth {
		t.Fatalf("current merge: %+v err=%v", merged, err)
	}
	approved, err := s.GetPendingSubmission(ctx, sub.ID)
	if err != nil || approved.PromotedNodeID == nil || *approved.PromotedNodeID != known.ID {
		t.Fatalf("approval after current merge: %+v err=%v", approved, err)
	}
}

func TestReportedNodeUsesServerTimeForLegacyAndFuture(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	now := func() time.Time {
		var ts time.Time
		if err := s.(*pgStore).pool.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&ts); err != nil {
			t.Fatal(err)
		}
		return ts
	}
	future := now().Add(24 * time.Hour)
	for _, at := range []*time.Time{nil, &future} {
		for _, key := range [][]byte{nil, []byte("key")} {
			before := now()
			n, err := s.UpsertReportedNode(ctx, "test.invalid:1", key, at)
			if err != nil {
				t.Fatal(err)
			}
			after := now()
			a := reportedAddress(t, s, n, n.Address)
			for _, ts := range []time.Time{n.LastSeen, a.LastSeen} {
				if ts.Before(before) || ts.After(after) {
					t.Fatalf("reported at %v, key %q: %v outside [%v, %v]", at, key, ts, before, after)
				}
			}
		}
	}
}

func TestReportedNodeConfirmationChecksAliasClock(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	const address = "reused.invalid:18189"
	early := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	n := reportedNode(t, s, address, "", early)
	// Local discovery updates the node and alias in separate statements.
	// Model an observation made between their respective server timestamps.
	later := early.Add(2 * time.Millisecond)
	if _, err := s.(*pgStore).pool.Exec(ctx, "UPDATE node_addresses SET last_seen=$2 WHERE node_id=$1", n.ID, later); err != nil {
		t.Fatal(err)
	}
	stale := reportedNode(t, s, address, "old", early.Add(time.Millisecond))
	if stale.ID == n.ID || !reportedAddress(t, s, n, address).LastSeen.Equal(later) {
		t.Fatalf("stale confirmation promoted a newer association: %+v", stale)
	}
	current := reportedNode(t, s, address, "new", later.Add(time.Millisecond))
	if current.ID != n.ID || string(current.PublicKey) != "new" || !current.LastSeen.Equal(later.Add(time.Millisecond)) {
		t.Fatalf("current confirmation failed to promote: %+v", current)
	}
}
