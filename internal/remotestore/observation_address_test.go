package remotestore

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestObservedAddressesSurviveSameKeyAliases(t *testing.T) {
	const a = "198.51.100.41:18189"
	const b = "198.51.100.42:18189"
	const c = "198.51.100.43:18189"
	key := []byte("shared-key")
	for _, order := range [][]string{{a, b}, {b, a}} {
		t.Run(order[0]+"-first", func(t *testing.T) {
			s := mustNewStore(t, testConfig("https://central.invalid"))
			ctx := t.Context()
			peer, err := s.UpsertConfirmedNode(ctx, c, []byte("other-key"), storage.DiscoverySourceP2P)
			if err != nil {
				t.Fatal(err)
			}
			var canonical storage.Node
			for i, addr := range order {
				n, err := s.UpsertConfirmedNode(ctx, addr, key, storage.DiscoverySourceP2P)
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					canonical = n
				} else if n.ID != canonical.ID {
					t.Fatalf("same-key aliases must keep one canonical ID, got %s and %s", canonical.ID, n.ID)
				}
				if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{
					NodeID: n.ID, ObservedAddress: addr, ProbeSource: storage.ProbeSourceP2P, Reachable: true,
				}); err != nil {
					t.Fatal(err)
				}
				if err := s.RecordPeerEdgeObservation(ctx, n.ID, peer.ID, storage.PeerEdgeReportMeta{
					FromAddress: addr, ToAddress: c,
				}); err != nil {
					t.Fatal(err)
				}
				if err := s.RecordPeerEdgeObservation(ctx, peer.ID, n.ID, storage.PeerEdgeReportMeta{
					FromAddress: c, ToAddress: addr,
				}); err != nil {
					t.Fatal(err)
				}
			}
			for i, addr := range order {
				h := s.pendingHealth[i]
				out, back := s.pendingEdges[2*i], s.pendingEdges[2*i+1]
				if h.Address != addr || h.PublicKey != hex.EncodeToString(key) ||
					out.FromAddress != addr || out.ToAddress != c || out.FromPublicKey != hex.EncodeToString(key) ||
					back.FromAddress != c || back.ToAddress != addr || back.ToPublicKey != hex.EncodeToString(key) {
					t.Errorf("observed %s, queued health %+v, outgoing %+v, incoming %+v", addr, h, out, back)
				}
			}
			// Once queued, a later alias cannot rewrite the recorded address.
			if _, err := s.UpsertConfirmedNode(ctx, "198.51.100.44:18189", key, storage.DiscoverySourceP2P); err != nil {
				t.Fatal(err)
			}
			if s.pendingHealth[1].Address != order[1] || s.pendingEdges[2].FromAddress != order[1] {
				t.Fatal("later alias changed an already queued observation")
			}
			// The optional fields preserve the previous ID-only contract.
			if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{NodeID: canonical.ID, ProbeSource: storage.ProbeSourceP2P}); err != nil {
				t.Fatal(err)
			}
			if got := s.pendingHealth[2].Address; got != order[0] {
				t.Errorf("ID-only fallback address = %q, want %q", got, order[0])
			}
		})
	}
}

func TestObservedAliasAfterSeedWithdrawal(t *testing.T) {
	ctx := t.Context()
	s := mustNewStore(t, testConfig("https://central.invalid"))
	seed := seedListWireCandidate{NodeID: deterministicNodeID("seed:1"), PublicKey: "aa", Addresses: []string{"198.51.100.51:18189", "198.51.100.52:18189"}}
	seedFixture(t, s, seed)
	seedFixture(t, s)
	if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{
		NodeID: seed.NodeID, ObservedAddress: seed.Addresses[1], ProbeSource: storage.ProbeSourceP2P,
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.pendingHealth[0]; got.Address != seed.Addresses[1] || got.PublicKey != "aa" {
		t.Errorf("withdrawn alias observation = %+v", got)
	}
	// Another refresh must not rewrite a measurement already admitted to the
	// in-memory queue. Continuing a probe after two withdrawals is a separate
	// known seed-handle lifetime issue.
	seedFixture(t, s)
	if got := s.pendingHealth[0]; got.Address != seed.Addresses[1] || got.PublicKey != "aa" {
		t.Errorf("later withdrawal rewrote queued observation = %+v", got)
	}
}

func TestObservedAddressDoesNotCombineKeysAtOneSocket(t *testing.T) {
	ctx := t.Context()
	s := mustNewStore(t, testConfig("https://central.invalid"))
	const address = "198.51.100.61:18189"
	first, err := s.UpsertConfirmedNode(ctx, address, []byte("first"), storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.UpsertConfirmedNode(ctx, address, []byte("second"), storage.DiscoverySourceP2P)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == second.ID {
		t.Fatal("distinct keys at one socket shared an identity")
	}
	for _, id := range []storage.Node{first, second, first} {
		if err := s.RecordHealthCheck(ctx, storage.HealthCheckInput{
			NodeID: id.ID, ObservedAddress: address, ProbeSource: storage.ProbeSourceP2P,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordPeerEdgeObservation(ctx, first.ID, second.ID,
		storage.PeerEdgeReportMeta{FromAddress: address, ToAddress: address}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"first", "second", "first"} {
		if got := s.pendingHealth[i]; got.Address != address || got.PublicKey != hex.EncodeToString([]byte(want)) {
			t.Errorf("health %d = %+v, want address %s and key %q", i, got, address, want)
		}
	}
	if got := s.pendingEdges[0]; got.FromAddress != address || got.ToAddress != address ||
		got.FromPublicKey != hex.EncodeToString([]byte("first")) || got.ToPublicKey != hex.EncodeToString([]byte("second")) {
		t.Errorf("edge combined distinct keys: %+v", got)
	}
}

func TestDeliveryRejectsOnlyConflictingObservedAlias(t *testing.T) {
	const badAddress = "198.51.100.151:18189"
	const peerAddress = "198.51.100.152:18189"
	for _, conflictFirst := range []bool{false, true} {
		for _, split := range []bool{false, true} {
			t.Run(fmt.Sprintf("conflict-first=%t/split=%t", conflictFirst, split), func(t *testing.T) {
				ctx := t.Context()
				s, central, valid := newDeliveryPair(t, false)
				_, err := central.UpsertDiscoveredNode(ctx, valid.Address, storage.DiscoverySourceRegistry, map[string]any{"owner": "Alice"}, nil)
				requireDeliveryOK(t, err)
				_, err = central.UpsertDiscoveredNode(ctx, badAddress, storage.DiscoverySourceRegistry, map[string]any{"owner": "Bob"}, nil)
				requireDeliveryOK(t, err)
				peer, err := central.UpsertConfirmedNode(ctx, peerAddress, []byte("edge-target"), storage.DiscoverySourceP2P)
				requireDeliveryOK(t, err)
				localPeer, err := s.UpsertConfirmedNode(ctx, peerAddress, peer.PublicKey, storage.DiscoverySourceP2P)
				requireDeliveryOK(t, err)
				order := []string{valid.Address, badAddress}
				if conflictFirst {
					order[0], order[1] = order[1], order[0]
				}
				for _, addr := range order {
					alias, err := s.UpsertConfirmedNode(ctx, addr, valid.PublicKey, storage.DiscoverySourceP2P)
					requireDeliveryOK(t, err)
					version := addr
					requireDeliveryOK(t, s.RecordHealthCheck(ctx, storage.HealthCheckInput{
						NodeID: alias.ID, ObservedAddress: addr, ProbeSource: storage.ProbeSourceP2P,
						Reachable: true, Version: &version,
					}))
					requireDeliveryOK(t, s.RecordPeerEdgeObservation(ctx, alias.ID, localPeer.ID,
						storage.PeerEdgeReportMeta{FromAddress: addr, ToAddress: peerAddress}))
					if split {
						requireDeliveryOK(t, s.flushOnce(ctx))
					}
				}
				if !split {
					requireDeliveryOK(t, s.flushOnce(ctx))
				}
				h, err := central.GetNodeHistory(ctx, valid.ID, 10)
				requireDeliveryOK(t, err)
				edges, err := central.ListNodeEdges(ctx, valid.ID, 10)
				requireDeliveryOK(t, err)
				if len(h) != 1 || h[0].Version == nil || *h[0].Version != valid.Address ||
					len(edges) != 1 || edges[0].FromNodeID != valid.ID || edges[0].ToNodeID != peer.ID ||
					s.DeliveryStats().CentralRejected != 3 {
					t.Errorf("valid history=%+v, edges=%+v, rejected=%d", h, edges, s.DeliveryStats().CentralRejected)
				}
			})
		}
	}
}
