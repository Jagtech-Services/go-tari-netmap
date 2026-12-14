package remotestore

import (
	"bytes"
	"testing"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestDeliverySharedEndpointKeepsDistinctKeys(t *testing.T) {
	for _, limit := range []int{1, 100} {
		name := "same report"
		if limit == 1 {
			name = "one record per report"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, central, first := newDeliveryPair(t, false)
			s.cfg.FlushBatchSize = limit
			const source = storage.DiscoverySourceP2P
			original, err := s.UpsertConfirmedNode(ctx, first.Address, first.PublicKey, source)
			requireDeliveryOK(t, err)
			requireDeliveryOK(t, s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: original.ID, ProbeSource: storage.ProbeSourceP2P, Reachable: true}))
			key := bytes.Repeat([]byte{0x4a}, 32)
			other, err := s.UpsertConfirmedNode(ctx, first.Address, key, source)
			requireDeliveryOK(t, err)
			requireDeliveryOK(t, s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: other.ID, ProbeSource: storage.ProbeSourceGRPC, Reachable: false}))
			requireDeliveryOK(t, s.RecordPeerEdgeObservation(ctx, original.ID, other.ID))
			requireDeliveryOK(t, s.flushOnce(ctx))
			second, err := central.GetReportedNode(ctx, first.Address, key)
			requireDeliveryOK(t, err)
			if first.ID == second.ID || s.DeliveryStats().CentralRejected != 0 {
				t.Fatalf("distinct confirmed keys lost, rejected %d", s.DeliveryStats().CentralRejected)
			}
			h1, err := central.GetNodeHistory(ctx, first.ID, 10)
			requireDeliveryOK(t, err)
			h2, err := central.GetNodeHistory(ctx, second.ID, 10)
			requireDeliveryOK(t, err)
			if len(h1) != 1 || !h1[0].Reachable || len(h2) != 1 || h2[0].Reachable {
				t.Fatalf("bad attribution, first=%v second=%v", h1, h2)
			}
			edges, err := central.ListNodeEdges(ctx, first.ID, 10)
			requireDeliveryOK(t, err)
			if len(edges) != 1 || edges[0].FromNodeID != first.ID || edges[0].ToNodeID != second.ID {
				t.Fatalf("wrong edge for reused address: %+v", edges)
			}
		})
	}
}

func TestDeliveryLostAckCannotReassignEndpoint(t *testing.T) {
	ctx := t.Context()
	s, central, first := newDeliveryPair(t, true)
	queueDeliveryHealth(t, s, first, storage.ProbeSourceP2P, true)
	if s.flushOnce(ctx) == nil {
		t.Fatal("expected a lost acknowledgement")
	}
	second, err := central.UpsertConfirmedNode(ctx, first.Address, bytes.Repeat([]byte{0x4a}, 32), storage.DiscoverySourceP2P)
	requireDeliveryOK(t, err)
	requireDeliveryOK(t, s.flushOnce(ctx))
	latest, err := central.UpsertDiscoveredNode(ctx, first.Address, storage.DiscoverySourceP2P, nil, nil)
	requireDeliveryOK(t, err)
	h, err := central.GetNodeHistory(ctx, first.ID, 10)
	requireDeliveryOK(t, err)
	if latest.ID != second.ID || len(h) != 1 || s.DeliveryStats().CentralRejected != 0 {
		t.Fatalf("latest key %v, old-key samples %d, rejected %d", latest.ID, len(h), s.DeliveryStats().CentralRejected)
	}
}

func TestDeliveryPermanentConflictCannotStallQueue(t *testing.T) {
	ctx := t.Context()
	s, c, n := newDeliveryPair(t, false)
	_, err := c.UpsertDiscoveredNode(ctx, n.Address, storage.DiscoverySourceRegistry, map[string]any{"owner": "Alice"}, nil)
	requireDeliveryOK(t, err)
	const other = "198.51.100.25:18189"
	_, err = c.UpsertDiscoveredNode(ctx, other, storage.DiscoverySourceRegistry, map[string]any{"owner": "Bob"}, nil)
	requireDeliveryOK(t, err)
	independent, err := c.UpsertConfirmedNode(ctx, "198.51.100.30:18189", []byte("independent"), storage.DiscoverySourceP2P)
	requireDeliveryOK(t, err)
	s.cfg.FlushBatchSize = 1
	// First the confirmation, then a separate measurement referencing
	// its rejected address. Both are permanent item-level failures.
	queueDeliveryHealth(t, s, storage.Node{Address: other, PublicKey: n.PublicKey}, storage.ProbeSourceP2P, true)
	requireDeliveryOK(t, s.flushOnce(ctx))
	if s.PendingRecordCount() != 0 || s.DeliveryStats().CentralRejected != 2 {
		t.Fatalf("rejected report did not drain, stats=%+v", s.DeliveryStats())
	}
	queueDeliveryHealth(t, s, independent, storage.ProbeSourceP2P, true)
	requireDeliveryOK(t, s.flushOnce(ctx))
	h, err := c.GetNodeHistory(ctx, independent.ID, 10)
	requireDeliveryOK(t, err)
	if len(h) != 1 || s.PendingRecordCount() != 0 || s.DeliveryStats().CentralRejected != 2 {
		t.Fatalf("independent samples=%d stats=%+v", len(h), s.DeliveryStats())
	}
}
