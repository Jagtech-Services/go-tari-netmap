package remotestore

import (
	"context"
	"maps"
	"slices"
	"sort"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func copyNode(n storage.Node) storage.Node {
	n.PublicKey = slices.Clone(n.PublicKey)
	n.Label = snapshotValue(n.Label)
	n.Tags = maps.Clone(n.Tags)
	return n
}

// Pin one immutable generation for the responder's ListNodes and
// ListNodeAddressesForNodes pair. Other Store operations use scanner state.
type peerSnapshot struct {
	storage.Store
	nodes map[uuid.UUID]*trackedNode
}

func (s *Store) SeedSnapshot() storage.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	return peerSnapshot{Store: s, nodes: s.eligibleLocked()}
}

func (s *Store) eligibleLocked() map[uuid.UUID]*trackedNode {
	if s.seeds.fresh(s.cfg.SeedMaxAge) {
		return s.seeds.nodes
	}
	return nil
}

func (v peerSnapshot) ListNodes(ctx context.Context, filter storage.NodeFilter) ([]storage.Node, error) {
	return listNodes(v.nodes, filter), nil
}

func (v peerSnapshot) ListNodeAddressesForNodes(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]storage.NodeAddress, error) {
	return addressesForNodes(v.nodes, ids, nil), nil
}

func matchesFilterLocked(tn *trackedNode, filter storage.NodeFilter) bool {
	n := tn.node

	if filter.DiscoverySource != "" && n.DiscoverySource != filter.DiscoverySource {
		return false
	}
	if filter.Confirmed != nil {
		confirmed := len(n.PublicKey) > 0
		if *filter.Confirmed != confirmed {
			return false
		}
	}
	if filter.HasHealthChecks != nil && *filter.HasHealthChecks != tn.hasHealthChecks {
		return false
	}
	if filter.Owned != nil && *filter.Owned != isOwnedTags(n.Tags) {
		return false
	}

	return true
}

// ReachableSince on a satellite means the current central opt-in and
// health window. Local probes never qualify a peer for publication.
func (s *Store) listNodesLocked(filter storage.NodeFilter) []storage.Node {
	if filter.ReachableSince != nil {
		return listNodes(s.eligibleLocked(), filter)
	}
	return listNodes(s.nodes, filter)
}

func listNodes(nodes map[uuid.UUID]*trackedNode, filter storage.NodeFilter) []storage.Node {
	matched := make([]storage.Node, 0, len(nodes))
	for _, tn := range nodes {
		if matchesFilterLocked(tn, filter) {
			matched = append(matched, copyNode(tn.node))
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Address == matched[j].Address {
			return slices.Compare(matched[i].ID[:], matched[j].ID[:]) < 0
		}
		return matched[i].Address < matched[j].Address
	})
	if filter.Offset > 0 {
		if filter.Offset >= len(matched) {
			return []storage.Node{}
		}
		matched = matched[filter.Offset:]
	}
	if filter.Limit > 0 && filter.Limit < len(matched) {
		matched = matched[:filter.Limit]
	}
	return matched
}

// ListNodes implements storage.Store, serving entirely from this store's local cache/tracked
// state -- see this package's doc comment for the full read model. A zero-value filter returns
// every locally known node, unpaginated, exactly like pgStore's own ListNodes -- this is
// relied upon by internal/collector's DiscoverOwned/RefreshGeoIP call sites that pass a bare
// storage.NodeFilter{}.
func (s *Store) ListNodes(ctx context.Context, filter storage.NodeFilter) ([]storage.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listNodesLocked(filter), nil
}

// CountNodes implements storage.Store, mirroring ListNodes but ignoring Limit/Offset, exactly
// like pgStore.CountNodes.
func (s *Store) CountNodes(ctx context.Context, filter storage.NodeFilter) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	filter.Limit = 0
	filter.Offset = 0
	return len(s.listNodesLocked(filter)), nil
}

// GetNode implements storage.Store, returning storage.ErrNotFound for any id this store has
// never resolved (neither via a cache refresh nor a local Upsert* call).
func (s *Store) GetNode(ctx context.Context, id uuid.UUID) (storage.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tn, ok := s.nodes[s.canonicalLocked(id)]
	if !ok {
		return storage.Node{}, storage.ErrNotFound
	}
	return copyNode(tn.node), nil
}

// ListNodeAddresses implements storage.Store, returning every address this store has ever
// recorded for nodeID (either from a cache refresh, which may report several addresses per
// node, or accumulated across repeated local UpsertDiscoveredNode/UpsertConfirmedNode calls
// for different addresses that resolved to the same ID). An unknown nodeID returns an empty,
// non-nil slice -- mirroring pgStore's own "no rows" behavior -- rather than an error, since
// this is a plain lookup, not an existence assertion.
func (s *Store) ListNodeAddresses(ctx context.Context, nodeID uuid.UUID) ([]storage.NodeAddress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tn, ok := s.nodes[s.canonicalLocked(nodeID)]
	if !ok {
		return []storage.NodeAddress{}, nil
	}
	out := make([]storage.NodeAddress, len(tn.addresses))
	copy(out, tn.addresses)
	return out, nil
}

// ListNodeAddressesForNodes is the batch form of ListNodeAddresses. Both
// methods accept a pre-promotion ID from a running probe.
func (s *Store) ListNodeAddressesForNodes(ctx context.Context, nodeIDs []uuid.UUID) (map[uuid.UUID][]storage.NodeAddress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return addressesForNodes(s.nodes, nodeIDs, s.canonicalLocked), nil
}

func addressesForNodes(nodes map[uuid.UUID]*trackedNode, nodeIDs []uuid.UUID, canonical func(uuid.UUID) uuid.UUID) map[uuid.UUID][]storage.NodeAddress {
	out := make(map[uuid.UUID][]storage.NodeAddress, len(nodeIDs))
	for _, id := range nodeIDs {
		key := id
		if canonical != nil {
			key = canonical(id)
		}
		tn, ok := nodes[key]
		if !ok {
			out[id] = []storage.NodeAddress{}
			continue
		}
		addrs := make([]storage.NodeAddress, len(tn.addresses))
		copy(addrs, tn.addresses)
		out[id] = addrs
	}
	return out
}
