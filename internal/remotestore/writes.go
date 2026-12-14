package remotestore

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// Stamp records before sizing them. Go marshals this UTC time as RFC3339Nano,
// with the same microsecond precision as PostgreSQL. Keep the monotonic local
// time separately for queue expiry.
func observedAt(now time.Time) time.Time {
	return now.UTC().Truncate(time.Microsecond)
}

func newObservation(now time.Time) (observation, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return observation{}, errRemoteStore("generate observation ID: %w", err)
	}
	return observation{EventID: id, ObservedAt: observedAt(now)}, nil
}

// Freeze optional scalar values so the caller can reuse its input after enqueue.
func snapshotValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// maybeSignalFlushLocked non-blockingly signals s.flushTrigger once the combined
// pending-buffer size reaches flushBatchSize, so Run's select loop flushes immediately rather
// than waiting for the next FlushInterval tick. Callers must hold s.mu. The channel is
// buffered 1 and the send is non-blocking (select/default) specifically so that a burst of
// many upserts in a row -- each individually crossing the threshold check -- signals at most
// once per outstanding flush, never blocks the caller, and never panics on a full channel.
func (s *Store) maybeSignalFlushLocked() {
	// Only arrivals since the active flush began need another trigger.
	total := s.pendingCountsLocked().total() - s.flushing
	if total < s.flushBatchSize() {
		return
	}
	select {
	case s.flushTrigger <- struct{}{}:
	default:
	}
}

// UpsertDiscoveredNode implements storage.Store. It resolves/creates a local trackedNode for
// address (see ensureTrackedLocked), merges discoverySource/tags/label into it exactly like
// pgStore's own UpsertDiscoveredNode (discovery_source merges to storage.DiscoverySourceBoth
// on a differing value; tags are merged, never replaced; a non-nil label overwrites), and
// buffers address as a discovered_nodes entry for the next flush.
//
// tags is merged into the LOCAL copy only -- today's POST /internal/collectors/report wire
// contract has no field for propagating arbitrary tags centrally (the only tag this store's
// wire protocol can ever cause the central API to set is tags.role = "collector", via
// Config.SelfAddresses' self_identity mechanism, entirely independent of this method). Every
// real call site in internal/collector/internal/api that this store is actually exercised
// against always passes a nil tags argument; a non-nil, non-empty tags argument here is
// logged as a heads-up rather than silently, invisibly dropped.
func (s *Store) UpsertDiscoveredNode(ctx context.Context, address string, discoverySource storage.DiscoverySource, tags map[string]any, label *string) (storage.Node, error) {
	if address == "" {
		return storage.Node{}, errRemoteStore("address is required")
	}
	if discoverySource == "" {
		return storage.Node{}, errRemoteStore("discovery_source is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return storage.Node{}, errClosed
	}
	if err := ctx.Err(); err != nil {
		return storage.Node{}, err
	}

	now := time.Now()
	record := reportWireDiscoveredNode{Address: address, ObservedAt: observedAt(now)}
	q, err := s.admitLocked(record, now)
	if err != nil {
		return storage.Node{}, err
	}
	record.queued = q
	id := s.resolveNodeIDLocked(address, nil)
	tn := s.ensureTrackedLocked(id, address, q.at)

	if tn.node.DiscoverySource == "" {
		tn.node.DiscoverySource = discoverySource
	} else if tn.node.DiscoverySource != discoverySource {
		tn.node.DiscoverySource = storage.DiscoverySourceBoth
	}
	if len(tags) > 0 {
		if tn.node.Tags == nil {
			tn.node.Tags = map[string]any{}
		}
		for k, v := range tags {
			tn.node.Tags[k] = v
		}
		s.logf("remotestore: UpsertDiscoveredNode(%s) received non-empty tags %v -- merged into this store's local copy only, NOT propagated to the central API (today's report wire contract has no field for arbitrary tag propagation; only self_identity->role=collector is supported)", address, tags)
	}
	if label != nil {
		tn.node.Label = snapshotValue(label)
	}
	tn.node.LastSeen = q.at

	s.pendingDiscovered = append(s.pendingDiscovered, record)
	s.maybeSignalFlushLocked()

	return copyNode(tn.node), nil
}

// UpsertConfirmedNode implements storage.Store. It resolves/creates a local trackedNode for
// address, sets its PublicKey, merges discoverySource (same DiscoverySourceBoth-on-mismatch
// semantics as UpsertDiscoveredNode above), and buffers a confirmed_nodes entry for the next
// flush.
func (s *Store) UpsertConfirmedNode(ctx context.Context, address string, publicKey []byte, discoverySource storage.DiscoverySource) (storage.Node, error) {
	if address == "" {
		return storage.Node{}, errRemoteStore("address is required")
	}
	if len(publicKey) == 0 {
		return storage.Node{}, errRemoteStore("public_key is required")
	}
	if discoverySource == "" {
		return storage.Node{}, errRemoteStore("discovery_source is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return storage.Node{}, errClosed
	}
	if err := ctx.Err(); err != nil {
		return storage.Node{}, err
	}

	now := time.Now()
	record := reportWireConfirmedNode{
		Address: address, PublicKey: hex.EncodeToString(publicKey), DiscoverySource: string(discoverySource),
		ObservedAt: observedAt(now),
	}
	q, err := s.admitLocked(record, now)
	if err != nil {
		return storage.Node{}, err
	}
	record.queued = q
	id := s.resolveNodeIDLocked(address, publicKey)
	tn := s.ensureTrackedLocked(id, address, q.at)
	s.idByKey[string(publicKey)] = id

	tn.node.PublicKey = append([]byte(nil), publicKey...)
	if tn.node.DiscoverySource == "" {
		tn.node.DiscoverySource = discoverySource
	} else if tn.node.DiscoverySource != discoverySource {
		tn.node.DiscoverySource = storage.DiscoverySourceBoth
	}
	tn.node.LastSeen = q.at

	s.pendingConfirmed = append(s.pendingConfirmed, record)
	s.maybeSignalFlushLocked()

	return copyNode(tn.node), nil
}

// RecordHealthCheck snapshots the address observed by the probe and the key
// associated with its resolved node. The optional address is needed when
// several addresses share one canonical node ID. An unresolvable ID indicates
// a caller error.
func (s *Store) RecordHealthCheck(ctx context.Context, in storage.HealthCheckInput) error {
	if in.ProbeSource == "" {
		return errRemoteStore("probe_source is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	target, ok := s.reportTargetLocked(in.NodeID)
	if !ok {
		return errRemoteStore("record health check: unknown node id %s (never resolved by this store instance)", in.NodeID)
	}
	if in.ObservedAddress != "" {
		target.address = in.ObservedAddress
	}

	now := time.Now()
	event, err := newObservation(now)
	if err != nil {
		return err
	}
	record := reportWireHealthCheck{
		observation:           event,
		Address:               target.address,
		PublicKey:             target.publicKey,
		Reachable:             in.Reachable,
		ProbeSource:           string(in.ProbeSource),
		Height:                snapshotValue(in.Height),
		ChainTipHeight:        snapshotValue(in.ChainTipHeight),
		Version:               snapshotValue(in.Version),
		LatencyMS:             snapshotValue(in.LatencyMS),
		RxtHashrate:           snapshotValue(in.RxtHashrate),
		C29Hashrate:           snapshotValue(in.C29Hashrate),
		Sha3xHashrate:         snapshotValue(in.Sha3xHashrate),
		PeerIdentityUpdatedAt: snapshotValue(in.PeerIdentityUpdatedAt),
	}
	q, err := s.admitLocked(record, now)
	if err != nil {
		return err
	}
	record.queued = q
	if tn := s.nodes[s.canonicalLocked(in.NodeID)]; tn != nil {
		tn.local = true
		tn.hasHealthChecks = true
		tn.node.LastSeen = event.ObservedAt
		if _, known := s.idByAddress[target.address]; !known {
			s.idByAddress[target.address] = tn.node.ID
		}
		s.probeSequence++
		tn.rememberProbe(probeResult{event, in.ProbeSource, in.Reachable, s.probeSequence})
	}
	s.pendingHealth = append(s.pendingHealth, record)
	s.maybeSignalFlushLocked()
	return nil
}

// RecordPeerEdgeObservation snapshots both endpoints for the next flush.
// Optional observed addresses keep each endpoint distinct when same-key
// aliases share a canonical node ID.
//
// The satellite generates its own event identity for each local observation.
// It uses observed endpoint hints, while the receiving API alone assigns
// collector attribution and report batch identity.
func (s *Store) RecordPeerEdgeObservation(ctx context.Context, fromNodeID, toNodeID uuid.UUID, meta ...storage.PeerEdgeReportMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	from, ok := s.reportTargetLocked(fromNodeID)
	if !ok {
		return errRemoteStore("record peer edge: unknown from-node id %s (never resolved by this store instance)", fromNodeID)
	}
	to, ok := s.reportTargetLocked(toNodeID)
	if !ok {
		return errRemoteStore("record peer edge: unknown to-node id %s (never resolved by this store instance)", toNodeID)
	}
	if len(meta) > 0 {
		if meta[0].FromAddress != "" {
			from.address = meta[0].FromAddress
		}
		if meta[0].ToAddress != "" {
			to.address = meta[0].ToAddress
		}
	}

	now := time.Now()
	event, err := newObservation(now)
	if err != nil {
		return err
	}
	record := reportWirePeerEdge{
		observation: event, FromAddress: from.address, ToAddress: to.address,
		FromPublicKey: from.publicKey, ToPublicKey: to.publicKey,
	}
	q, err := s.admitLocked(record, now)
	if err != nil {
		return err
	}
	record.queued = q
	s.pendingEdges = append(s.pendingEdges, record)
	s.maybeSignalFlushLocked()
	return nil
}
