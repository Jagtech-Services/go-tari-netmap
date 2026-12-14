package remotestore

import (
	"encoding/hex"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// addressNamespace is a fixed, arbitrary namespace UUID used only to derive stable,
// per-process synthetic node IDs for addresses this satellite has upserted locally but that
// no GET /nodes/seed_list refresh has (yet) revealed the real central-authoritative ID for --
// see deterministicNodeID and this package's doc comment on the "Node identity" section for
// the full rationale. It carries no other meaning and must never change (changing it would
// make every previously-generated synthetic ID for a given address inconsistent across a
// binary upgrade, though since these IDs are never persisted anywhere -- they live only in
// this process' memory for the lifetime of one run -- that would be a harmless, purely
// cosmetic churn, not a correctness bug).
var addressNamespace = uuid.MustParse("6f2b6c9e-6a97-4c1a-9e2c-2f6b6a2d9b31")

// deterministicNodeID derives a stable, version-5 (SHA-1-based) UUID from address. Calling
// this twice for the same address always returns the same UUID -- this is exactly the
// property resolveNodeIDLocked/ensureTrackedLocked need to keep a single node's identity
// self-consistent across repeated local UpsertDiscoveredNode/UpsertConfirmedNode calls within
// one process run, without any central round trip.
func deterministicNodeID(address string) uuid.UUID {
	return uuid.NewSHA1(addressNamespace, []byte(address))
}

// Prefer a confirmed key over an address. Addresses may legitimately be
// shared by different confirmed nodes. A cached key is never overwritten by
// a later handshake at the same endpoint.
func (s *Store) resolveNodeIDLocked(address string, publicKey []byte) uuid.UUID {
	local := s.idByAddress[address]
	if len(publicKey) > 0 {
		if id, ok := s.idByKey[string(publicKey)]; ok {
			if old := s.nodes[local]; old != nil && len(old.node.PublicKey) == 0 {
				s.mergeLocked(local, s.nodes[id])
			}
			return id
		}
		if local != uuid.Nil && len(s.nodes[local].node.PublicKey) == 0 {
			return local
		}
	} else {
		if id := s.seeds.byAddress[address]; id != uuid.Nil && s.seeds.fresh(s.cfg.SeedMaxAge) {
			return id
		}
		if local != uuid.Nil {
			return local
		}
	}

	id := deterministicNodeID(address)
	if s.nodes[id] != nil || s.redirect[id] != uuid.Nil {
		// Keep the old handle usable for probes already in flight.
		id = uuid.NewSHA1(addressNamespace, append([]byte(address+"\x00"), publicKey...))
	}
	return id
}

func (s *Store) canonicalLocked(id uuid.UUID) uuid.UUID {
	for s.redirect[id] != uuid.Nil {
		id = s.redirect[id]
	}
	return id
}

type reportTarget struct {
	address, publicKey string
}

// Preserve the address issued with a probe's original handle. Resolve the
// key by identity, never by address, since different keys can share a socket.
func (s *Store) reportTargetLocked(id uuid.UUID) (reportTarget, bool) {
	canonical := s.canonicalLocked(id)
	target, ok := s.seeds.withdrawn[canonical]
	if tn := s.nodes[canonical]; tn != nil {
		target = reportTarget{tn.node.Address, hex.EncodeToString(tn.node.PublicKey)}
		ok = true
	}
	if address, known := s.addressByID[id]; known {
		target.address = address
	}
	return target, ok
}

// Keep all historical aliases in the scanner, including a confirmed address
// missing from a later seed list. Publication never reads this slice.
func (tn *trackedNode) rememberAddress(a storage.NodeAddress) {
	for i := range tn.addresses {
		known := &tn.addresses[i]
		if known.Address == a.Address {
			if a.FirstSeen.Before(known.FirstSeen) {
				known.FirstSeen = a.FirstSeen
			}
			if a.LastSeen.After(known.LastSeen) {
				known.LastSeen = a.LastSeen
			}
			return
		}
	}
	a.NodeID = tn.node.ID
	tn.addresses = append(tn.addresses, a)
}

// mergeLocked retires a compatible local ID. Never rewrite records already
// queued, or the original address a running probe received with its old ID.
func (s *Store) mergeLocked(oldID uuid.UUID, dst *trackedNode) {
	src := s.nodes[oldID]
	if src == nil || dst.node.ID == oldID {
		return
	}
	if src.node.FirstSeen.Before(dst.node.FirstSeen) {
		dst.node.FirstSeen = src.node.FirstSeen
	}
	if src.node.LastSeen.After(dst.node.LastSeen) {
		dst.node.LastSeen = src.node.LastSeen
	}
	if dst.node.Label == nil {
		dst.node.Label = src.node.Label
	}
	if len(src.node.Tags) > 0 {
		tags := maps.Clone(src.node.Tags)
		maps.Copy(tags, dst.node.Tags)
		dst.node.Tags = tags
	}
	if src.node.DiscoverySource != dst.node.DiscoverySource {
		dst.node.DiscoverySource = storage.DiscoverySourceBoth
	}
	for _, a := range src.addresses {
		dst.rememberAddress(a)
		if s.idByAddress[a.Address] == oldID {
			s.idByAddress[a.Address] = dst.node.ID
		}
	}
	dst.local = dst.local || src.local
	dst.hasHealthChecks = dst.hasHealthChecks || src.hasHealthChecks
	for _, h := range slices.Backward(src.history) {
		dst.rememberProbe(h)
	}
	if len(src.node.PublicKey) != 0 {
		s.idByKey[string(src.node.PublicKey)] = dst.node.ID
	}
	s.redirect[oldID] = dst.node.ID
	delete(s.nodes, oldID)
}

func (s *Store) ensureTrackedLocked(id uuid.UUID, address string, now time.Time) *trackedNode {
	tn := s.nodes[id]
	if tn == nil {
		tn = &trackedNode{node: storage.Node{ID: id, Address: address, FirstSeen: now}}
		s.nodes[id] = tn
		s.addressByID[id] = address
	}
	tn.local = true
	tn.rememberAddress(storage.NodeAddress{Address: address, FirstSeen: now, LastSeen: now})
	s.idByAddress[address] = id
	return tn
}

// isOwnedTags mirrors internal/collector's isPoolOwned predicate exactly (tags["pool_owned"]
// == a genuine JSON boolean true, OR a non-empty tags["owner"] string) -- duplicated here
// (rather than importing internal/collector for it) to keep this package's dependency surface
// minimal; see this package's doc comment for why this predicate is, in practice, almost never
// true for a cache-derived node today (GET /nodes/seed_list's wire response carries no Tags
// field at all -- see refreshCache) and only ever meaningful for a node this satellite tracks
// purely locally via a caller-supplied non-empty tags argument to UpsertDiscoveredNode.
func isOwnedTags(tags map[string]any) bool {
	if v, ok := tags["pool_owned"]; ok {
		if b, ok := v.(bool); ok && b {
			return true
		}
	}
	if v, ok := tags["owner"]; ok {
		if s, ok := v.(string); ok && s != "" {
			return true
		}
	}
	return false
}
