package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type failingConfirmation struct {
	storage.Store
	err      error
	recorded bool
}

func (s *failingConfirmation) UpsertConfirmedNode(context.Context, string, []byte, storage.DiscoverySource) (storage.Node, error) {
	return storage.Node{}, s.err
}

func (s *failingConfirmation) RecordHealthCheck(context.Context, storage.HealthCheckInput) error {
	s.recorded = true
	return nil
}

func TestPollOnceDoesNotCreditPreviousIdentityWhenConfirmationFails(t *testing.T) {
	s := &failingConfirmation{err: errors.New("confirmation failed")}
	old := storage.Node{ID: uuid.New(), Address: "test.invalid:1", PublicKey: []byte("old")}
	client := &fakeClient{info: map[string]NodeInfo{old.Address: {Reachable: true, PublicKey: []byte("new")}}}
	err := PollOnce(t.Context(), nil, client, nil, s, old)
	if !errors.Is(err, s.err) || s.recorded {
		t.Fatalf("poll error=%v recorded=%v", err, s.recorded)
	}
}

func TestPollOnceSubsequentTransportUsesSurvivorAndOriginalEndpoint(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("shared")
	primary, err := s.UpsertConfirmedNode(ctx, "primary.invalid:1", key, storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := s.UpsertDiscoveredNode(ctx, "alias.invalid:1", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	grpc := &fakeClient{info: map[string]NodeInfo{alias.Address: {Reachable: true, PublicKey: key}}}
	p2p := &fakeClient{info: map[string]NodeInfo{alias.Address: {Reachable: true}}}
	id, err := PollOnceResolved(ctx, grpc, p2p, nil, s, alias)
	if err != nil || id != primary.ID {
		t.Fatalf("id=%v err=%v", id, err)
	}
	checks, err := s.GetNodeHistory(ctx, id, 10)
	if err != nil || len(checks) != 2 || !checks[0].Reachable || !checks[1].Reachable {
		t.Fatalf("checks=%v err=%v", checks, err)
	}
}
