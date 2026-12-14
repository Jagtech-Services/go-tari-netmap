package remotestore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// seedListWireCandidate mirrors internal/api's exported PublicSeedCandidate JSON shape
// exactly (node_id, public_key as hex, label, addresses) -- see this package's doc comment
// for why this is independently defined rather than importing internal/api, and for the
// accounting of exactly what's NOT carried over the wire (notably: no Tags field at all, and
// no discovery_source).
type seedListWireCandidate struct {
	NodeID    uuid.UUID `json:"node_id"`
	PublicKey string    `json:"public_key"`
	Label     *string   `json:"label,omitempty"`
	Addresses []string  `json:"addresses"`
}

type seedListWireResponse struct {
	Candidates []seedListWireCandidate `json:"candidates"`
	Since      string                  `json:"since"`
}

// A complete generation of approved public keys and their exact addresses.
// Never share its mutable node fields with scanner state.
type seedSnapshot struct {
	refreshed time.Time
	nodes     map[uuid.UUID]*trackedNode
	byAddress map[string]uuid.UUID

	// Keep the previous generation's withdrawn handles for in-flight
	// probes only. They never appear in publication or discovery lookups.
	withdrawn map[uuid.UUID]reportTarget
}

func (v seedSnapshot) fresh(maxAge time.Duration) bool {
	return !v.refreshed.IsZero() && time.Since(v.refreshed) < maxAge
}

// A successful explicit [] withdraws all eligible peers. A malformed body or
// missing/null candidates list is a failed refresh and cannot renew the TTL.
func parseSeeds(body io.Reader) (seedSnapshot, error) {
	var parsed seedListWireResponse
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(&parsed); err != nil {
		return seedSnapshot{}, errRemoteStore("decode seed_list response: %w", err)
	}
	if parsed.Candidates == nil || decoder.Decode(new(any)) != io.EOF {
		return seedSnapshot{}, errRemoteStore("invalid seed_list response")
	}
	next := seedSnapshot{
		refreshed: time.Now(),
		nodes:     make(map[uuid.UUID]*trackedNode, len(parsed.Candidates)),
		byAddress: make(map[string]uuid.UUID),
	}
	keys := make(map[string]bool)
	for _, c := range parsed.Candidates {
		key, err := hex.DecodeString(c.PublicKey)
		if err != nil || len(key) == 0 || len(c.Addresses) == 0 || c.NodeID == uuid.Nil || next.nodes[c.NodeID] != nil || keys[string(key)] {
			return seedSnapshot{}, errRemoteStore("invalid or duplicate seed_list candidate %s", c.NodeID)
		}
		keys[string(key)] = true
		tn := &trackedNode{
			node: storage.Node{
				ID: c.NodeID, Address: c.Addresses[0], PublicKey: key,
				DiscoverySource: storage.DiscoverySourceBoth, Label: c.Label,
				FirstSeen: next.refreshed, LastSeen: next.refreshed,
			},
			hasHealthChecks: true,
		}
		for _, address := range c.Addresses {
			if strings.TrimSpace(address) == "" {
				return seedSnapshot{}, errRemoteStore("empty seed address for %s", c.NodeID)
			}
			tn.rememberAddress(storage.NodeAddress{Address: address, FirstSeen: next.refreshed, LastSeen: next.refreshed})
			// Ambiguous addresses require an actual public key to reconcile.
			if prev, ok := next.byAddress[address]; ok && prev != c.NodeID {
				next.byAddress[address] = uuid.Nil
			} else {
				next.byAddress[address] = c.NodeID
			}
		}
		next.nodes[c.NodeID] = tn
	}
	return next, nil
}

// refreshCache validates the entire response before committing a generation.
// Central has already applied opt-in, reachability and collector exclusions.
func (s *Store) refreshCache(ctx context.Context) error {
	url := strings.TrimRight(s.cfg.BaseURL, "/") + "/nodes/seed_list"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errRemoteStore("build seed_list request: %w", err)
	}

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return errRemoteStore("fetch seed_list: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return errRemoteStore("fetch seed_list: unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	next, err := parseSeeds(resp.Body)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	for id, seed := range next.nodes {
		if cur := s.nodes[id]; cur != nil && len(cur.node.PublicKey) > 0 && !bytes.Equal(cur.node.PublicKey, seed.node.PublicKey) {
			return errRemoteStore("seed_list changed the key of confirmed ID %s", id)
		}
	}

	for id, seed := range next.nodes {
		tn := s.nodes[id]
		if tn == nil {
			tn = &trackedNode{node: copyNode(seed.node)}
			s.nodes[id] = tn
		}
		// A central restore can re-introduce an ID previously folded into
		// another. Remove the old redirect before moving that key back.
		delete(s.redirect, id)
		s.mergeLocked(s.idByKey[string(seed.node.PublicKey)], tn)
		for _, a := range seed.addresses {
			localID := s.idByAddress[a.Address]
			if old := s.nodes[localID]; old != nil && len(old.node.PublicKey) == 0 && next.byAddress[a.Address] == id {
				s.mergeLocked(localID, tn)
			}
			tn.rememberAddress(a)
		}
		tn.node.PublicKey = slices.Clone(seed.node.PublicKey)
		tn.node.Address = seed.node.Address
		tn.node.DiscoverySource = storage.DiscoverySourceBoth
		if !tn.local || seed.node.Label != nil {
			tn.node.Label = snapshotValue(seed.node.Label)
		}
		tn.node.LastSeen = next.refreshed
		tn.hasHealthChecks = true
		s.idByKey[string(seed.node.PublicKey)] = id
		s.addressByID[id] = seed.node.Address
	}
	// A withdrawn source-only node no longer belongs to the scanner. A
	// locally observed peer keeps its history independently of publication.
	next.withdrawn = make(map[uuid.UUID]reportTarget)
	for id := range s.seeds.nodes {
		tn := s.nodes[id]
		if next.nodes[id] == nil && tn != nil && !tn.local {
			delete(s.nodes, id)
			delete(s.idByKey, string(tn.node.PublicKey))
			next.withdrawn[id] = reportTarget{s.addressByID[id], hex.EncodeToString(tn.node.PublicKey)}
			delete(s.addressByID, id)
		}
	}
	s.seeds = next
	return nil
}
