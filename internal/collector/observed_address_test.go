package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// A Store may return the primary address for two aliases of one key. Probe
// attribution still has to use the address that this collector actually dialed.
type observedAddressStore struct {
	storage.Store
	node   storage.Node
	checks []storage.HealthCheckInput
	edges  []storage.PeerEdgeReportMeta
}

func (s *observedAddressStore) UpsertConfirmedNode(context.Context, string, []byte, storage.DiscoverySource) (storage.Node, error) {
	return s.node, nil
}

func (s *observedAddressStore) UpsertDiscoveredNode(context.Context, string, storage.DiscoverySource, map[string]any, *string) (storage.Node, error) {
	return s.node, nil
}

func (s *observedAddressStore) RecordHealthCheck(_ context.Context, in storage.HealthCheckInput) error {
	s.checks = append(s.checks, in)
	return nil
}

func (s *observedAddressStore) RecordPeerEdgeObservation(_ context.Context, _, _ uuid.UUID, meta ...storage.PeerEdgeReportMeta) error {
	if len(meta) != 1 {
		return errors.New("missing observed edge endpoints")
	}
	s.edges = append(s.edges, meta[0])
	return nil
}

type observedAddressClient struct {
	info    NodeInfo
	infoErr error
	peers   []DiscoveredPeer
}

func (c observedAddressClient) GetInfo(context.Context, string) (NodeInfo, error) {
	return c.info, c.infoErr
}

func (c observedAddressClient) GetPeers(context.Context, string) ([]DiscoveredPeer, error) {
	return c.peers, nil
}

func TestPollRecordsObservedAddressForSharedKeyAlias(t *testing.T) {
	const primary = "8.8.8.8:18189"
	const alias = "1.1.1.1:18189"
	for _, tc := range []struct {
		name   string
		source storage.ProbeSource
		fail   bool
	}{
		{"p2p", storage.ProbeSourceP2P, false},
		{"grpc", storage.ProbeSourceGRPC, false},
		{"failed-p2p", storage.ProbeSourceP2P, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := storage.Node{ID: uuid.New(), Address: primary, PublicKey: []byte("shared-key")}
			store := &observedAddressStore{node: node}
			client := observedAddressClient{info: NodeInfo{Reachable: true, PublicKey: node.PublicKey}}
			if tc.fail {
				client.infoErr = errors.New("synthetic probe failure")
			}
			_, skip, err := pollOnceWithSource(t.Context(), client, store, &node, alias, tc.source)
			if skip || err != nil {
				t.Fatalf("probe skip=%t err=%v", skip, err)
			}
			if len(store.checks) != 1 || store.checks[0].ObservedAddress != alias || store.checks[0].NodeID != node.ID {
				t.Fatalf("recorded checks=%+v, want alias %q on canonical node", store.checks, alias)
			}
		})
	}
}

func TestWalkRecordsObservedEdgeEndpointsForSharedKeyAlias(t *testing.T) {
	const observedFrom = "8.8.8.8:18189"
	const observedTo = "1.1.1.1:18189"
	store := &observedAddressStore{node: storage.Node{ID: uuid.New(), Address: "9.9.9.9:18189", PublicKey: []byte("shared-key")}}
	client := observedAddressClient{peers: []DiscoveredPeer{{Address: observedTo}}}
	c := New(Config{})
	c.Storage = store
	c.P2PClient = client
	peers := c.walkNodePeers(t.Context(), client, "p2p", observedFrom)
	if len(peers) != 1 || len(store.edges) != 1 {
		t.Fatalf("peers=%v edges=%v", peers, store.edges)
	}
	if edge := store.edges[0]; edge.FromAddress != observedFrom || edge.ToAddress != observedTo {
		t.Errorf("recorded edge=%+v, want %q to %q", edge, observedFrom, observedTo)
	}
}
