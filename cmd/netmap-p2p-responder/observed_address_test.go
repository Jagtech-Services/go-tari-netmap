package main

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-lib/v3/p2p"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

type observedResponderStore struct {
	storage.Store
	checks []storage.HealthCheckInput
}

func (*observedResponderStore) UpsertConfirmedNode(_ context.Context, _ string, key []byte, _ storage.DiscoverySource) (storage.Node, error) {
	return storage.Node{ID: uuid.New(), Address: "198.51.100.8:18189", PublicKey: key}, nil
}

func (s *observedResponderStore) RecordHealthCheck(_ context.Context, in storage.HealthCheckInput) error {
	s.checks = append(s.checks, in)
	return nil
}

func TestResponderRecordsClaimedProbeAddress(t *testing.T) {
	const claimed = "198.51.100.7:18189"
	addr, err := p2p.EncodeMultiaddrString("/ip4/198.51.100.7/tcp/18189")
	if err != nil {
		t.Fatal(err)
	}
	store := &observedResponderStore{}
	r := &dbBackedResponder{store: store, logf: t.Logf, metrics: mustTestResponderMetrics(t)}
	r.onPeerIdentity(testAddr("203.0.113.50:41000"), []byte{0xaa, 0xbb}, &p2p.PeerInfo{
		Addresses: [][]byte{addr},
		Features:  p2p.FeaturesCommunicationNode,
	})
	if len(store.checks) != 1 || store.checks[0].ObservedAddress != claimed {
		t.Fatalf("checks=%+v, want observed address %q", store.checks, claimed)
	}
}
