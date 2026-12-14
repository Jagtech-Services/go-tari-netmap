package collector

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type schedulerIdentityStore struct {
	storage.Store
	confirmed, recorded chan struct{}
	first               sync.Once
}

func (s *schedulerIdentityStore) UpsertConfirmedNode(ctx context.Context, addr string, key []byte, src storage.DiscoverySource) (storage.Node, error) {
	n, err := s.Store.UpsertConfirmedNode(ctx, addr, key, src)
	s.first.Do(func() { close(s.confirmed) })
	return n, err
}

func (s *schedulerIdentityStore) RecordHealthCheck(ctx context.Context, in storage.HealthCheckInput) error {
	err := s.Store.RecordHealthCheck(ctx, in)
	if in.ProbeSource == storage.ProbeSourceP2P {
		close(s.recorded)
	}
	return err
}

func TestSchedulerParallelIdentityHandoff(t *testing.T) {
	for _, mode := range []string{"failure after merge", "failure before merge", "success without key", "two keys", "promoted elsewhere"} {
		t.Run(mode, func(t *testing.T) {
			store := newTestStore(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			const source = storage.DiscoverySourceP2P
			primary, err := store.UpsertConfirmedNode(ctx, "primary.invalid:1", []byte("first"), source)
			if err != nil {
				t.Fatal(err)
			}
			alias, err := store.UpsertDiscoveredNode(ctx, "alias.invalid:1", source, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			p2pID := primary.ID
			if mode == "two keys" {
				other, err := store.UpsertConfirmedNode(ctx, "other.invalid:1", []byte("second"), source)
				if err != nil {
					t.Fatal(err)
				}
				p2pID = other.ID
			}
			if mode == "promoted elsewhere" {
				p2pID = alias.ID
			}
			s := &schedulerIdentityStore{Store: store, confirmed: make(chan struct{}), recorded: make(chan struct{})}
			c := New(Config{})
			c.Storage = s
			entered := make(chan struct{})
			c.GRPCClient = schedulerClient{info: func(ctx context.Context, addr string) (NodeInfo, error) {
				// Require simultaneous network admission even when the two
				// transports return their identities in a prescribed order.
				wait := entered
				if mode == "failure before merge" {
					wait = s.recorded
				}
				select {
				case <-ctx.Done():
					return NodeInfo{}, ctx.Err()
				case <-wait:
				}
				if mode == "promoted elsewhere" {
					// The listing is stale. A different writer has already
					// confirmed the listed row without deleting it.
					n, err := store.UpsertConfirmedNode(ctx, addr, []byte("independent"), source)
					if err != nil || n.ID != alias.ID {
						t.Errorf("independent confirmation: %v %v", n.ID, err)
					}
				}
				return NodeInfo{Reachable: true, PublicKey: primary.PublicKey}, nil
			}}
			c.P2PClient = schedulerClient{info: func(ctx context.Context, addr string) (NodeInfo, error) {
				if addr != alias.Address {
					t.Errorf("dialed %s instead of alias", addr)
				}
				close(entered)
				if mode != "failure before merge" {
					select {
					case <-s.confirmed:
					case <-ctx.Done():
						return NodeInfo{}, ctx.Err()
					}
				}
				switch mode {
				case "two keys":
					return NodeInfo{Reachable: true, PublicKey: []byte("second")}, nil
				case "success without key":
					return NodeInfo{Reachable: true}, nil
				default:
					return NodeInfo{}, context.DeadlineExceeded
				}
			}}
			if err := c.PollNeverContacted(ctx); err != nil {
				t.Fatal(err)
			}
			want := map[storage.ProbeSource]uuid.UUID{
				storage.ProbeSourceGRPC: primary.ID,
				storage.ProbeSourceP2P:  p2pID,
			}
			for id := range map[uuid.UUID]bool{primary.ID: true, p2pID: true} {
				checks, err := s.GetNodeHistory(ctx, id, 10)
				if err != nil || c.progress[id].last.IsZero() {
					t.Fatalf("missing progress or history for %s: %v", id, err)
				}
				for _, h := range checks {
					success := h.ProbeSource == storage.ProbeSourceGRPC || mode == "two keys" || mode == "success without key"
					if want[h.ProbeSource] != h.NodeID || h.Reachable != success {
						t.Fatalf("misattributed health check: %+v", h)
					}
					delete(want, h.ProbeSource)
				}
			}
			if len(want) > 0 {
				t.Fatalf("missing observations: %v", want)
			}
		})
	}
}

type schedulerRedirectStore struct {
	schedulerStore
	canonical storage.Node
}

func (s schedulerRedirectStore) GetNode(context.Context, uuid.UUID) (storage.Node, error) {
	return s.canonical, nil
}

func TestSchedulerKeepsSatelliteHandleAndCanonicalProgress(t *testing.T) {
	alias, canonical := schedulerNode("alias.invalid:1"), schedulerNode("primary.invalid:1")
	c := New(Config{})
	var writes int
	s := scheduledStore{
		collector: c, job: &pollJob{node: &alias, confirmed: canonical.ID},
		Store: schedulerRedirectStore{canonical: canonical, schedulerStore: schedulerStore{
			record: func(in storage.HealthCheckInput) error {
				writes++
				if in.NodeID != alias.ID {
					t.Error("lost original address handle")
				}
				return nil
			},
		}},
	}
	in := storage.HealthCheckInput{NodeID: alias.ID, ProbeSource: storage.ProbeSourceP2P}
	if err := s.RecordHealthCheck(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.RecordHealthCheck(cancelled, in); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	if writes != 1 || c.progress[canonical.ID].last.IsZero() || !c.progress[alias.ID].last.IsZero() {
		t.Fatalf("writes=%d progress=%v", writes, c.progress)
	}
}
