package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// pollProgress stores outcomes instead of a precomputed deadline. The next
// pass uses the current confirmation and ownership, including changes made
// outside this collector. Only the last three failures affect the backoff.
type pollProgress struct {
	last     time.Time
	failures int
}

func (p *pollProgress) record(at time.Time, reachable bool) {
	p.last = at
	if reachable {
		p.failures = 0
	} else {
		p.failures = min(3, p.failures+1)
	}
}

func progressFromHistory(history []storage.HealthCheck) pollProgress {
	var p pollProgress
	// History is newest first. Replay chronologically so a success resets
	// the failure streak just as it does during normal operation.
	for i := len(history) - 1; i >= 0; i-- {
		p.record(history[i].Timestamp, history[i].Reachable)
	}
	return p
}

func (p pollProgress) due(n storage.Node, now time.Time) bool {
	return !now.Before(p.next(n))
}

func (p pollProgress) next(n storage.Node) time.Time {
	if p.last.IsZero() {
		return time.Time{}
	}
	return p.last.Add(pollDelay(n, p.last, p.failures))
}

func pollDelay(n storage.Node, at time.Time, failures int) time.Duration {
	if n.PublicKey != nil {
		if isPoolOwned(n) {
			return PollIntervalPoolOwned
		}
		return PollIntervalGeneric
	}
	age := at.Sub(n.FirstSeen)
	for _, checkpoint := range [...]time.Duration{NewNodeCheckpoint1, NewNodeCheckpoint2, NewNodeCheckpoint3} {
		if age < checkpoint {
			return checkpoint - age
		}
	}
	if failures >= 3 {
		return PollIntervalLikelyDead
	}
	return PollIntervalUnconfirmed
}

type localPollHistory interface {
	LocalPollHistory(context.Context, []uuid.UUID) (map[uuid.UUID][]storage.HealthCheck, error)
}

func (c *Collector) pollHistory(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]storage.HealthCheck, error) {
	if local, ok := c.Storage.(localPollHistory); ok {
		return local.LocalPollHistory(ctx, ids)
	}
	return c.Storage.GetNodeHistoryForNodes(ctx, ids, 3)
}

// pollInterval estimates the delay for a single node if its latest
// recorded attempt completed now. The scheduler computes the same delay
// from batched history at the actual completion time.
func (c *Collector) pollInterval(ctx context.Context, n storage.Node) time.Duration {
	var p pollProgress
	if n.PublicKey == nil && time.Since(n.FirstSeen) >= NewNodeCheckpoint3 {
		history, err := c.pollHistory(ctx, []uuid.UUID{n.ID})
		if err != nil {
			log.Printf("collector: get node history for %s: %v", n.Address, err)
			return PollIntervalUnconfirmed
		}
		if len(history[n.ID]) == 0 {
			return PollIntervalNeverContacted
		}
		p = progressFromHistory(history[n.ID])
	}
	return pollDelay(n, time.Now(), p.failures)
}

// Restore each node on first encounter, including checks completed before
// startup. The satellite batch reader holds local observations only. When
// that store has no persistent history after a restart, a node is due on
// first sight. A read error is different: retry on the next tick instead
// of starting the entire backlog at once.
func (c *Collector) restorePollProgress(ctx context.Context, nodes []storage.Node) error {
	ids := make([]uuid.UUID, 0, len(nodes))
	c.mu.Lock()
	for i := range nodes {
		if _, known := c.progress[nodes[i].ID]; !known {
			ids = append(ids, nodes[i].ID)
		}
	}
	c.mu.Unlock()

	const batchSize = 2048
	for len(ids) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch := ids[:min(len(ids), batchSize)]
		ids = ids[len(batch):]
		history, err := c.pollHistory(ctx, batch)
		if err != nil {
			return fmt.Errorf("collector: restore poll history: %w", err)
		}
		c.mu.Lock()
		for _, id := range batch {
			if _, known := c.progress[id]; known {
				continue // another pass already initialized or updated it
			}
			c.progress[id] = progressFromHistory(history[id])
		}
		c.mu.Unlock()
	}
	return nil
}

// scheduledStore advances the clock only after the underlying store accepts
// an observation. Use the written identity: a successful probe can merge
// its original placeholder into another node.
type scheduledStore struct {
	storage.Store
	collector *Collector
	job       *pollJob
}

// A transport may confirm a placeholder while a sibling is still dialing.
// Serialize just the storage operations within this poll job. A write that
// finishes first moves with the row in the merge transaction. A write
// arriving later sees the committed confirmation before choosing its ID.
// This also avoids a first-chunk TimescaleDB insert racing an identity
// update that has already locked the referenced node. Dials stay parallel.
func (s scheduledStore) UpsertConfirmedNode(ctx context.Context, address string, key []byte, source storage.DiscoverySource) (storage.Node, error) {
	j := s.job
	j.identityMu.Lock()
	defer j.identityMu.Unlock()
	if err := ctx.Err(); err != nil {
		return storage.Node{}, err
	}
	n, err := s.Store.UpsertConfirmedNode(ctx, address, key, source)
	if err == nil && j.node.PublicKey == nil && j.confirmed == uuid.Nil {
		// Only the first confirmation can promote this placeholder. An
		// address reused by a different key must not reassign that result.
		j.confirmed = n.ID
	}
	return n, err
}

func (s scheduledStore) RecordHealthCheck(ctx context.Context, in storage.HealthCheckInput) error {
	j := s.job
	j.identityMu.Lock()
	defer j.identityMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	progressID := in.NodeID
	if in.NodeID == j.node.ID && j.confirmed != uuid.Nil && j.confirmed != in.NodeID {
		// A different key at the same address isn't proof of a merge.
		// Only redirect a deleted row. The satellite accepts the old
		// handle to preserve the dialed address and returns its canonical
		// ID for scheduling. No extra read on ordinary polls.
		current, err := s.Store.GetNode(ctx, in.NodeID)
		switch {
		case errors.Is(err, storage.ErrNotFound):
			in.NodeID = j.confirmed
			progressID = j.confirmed
		case err != nil:
			return fmt.Errorf("collector: resolve scheduled poll identity: %w", err)
		default:
			progressID = current.ID
		}
	}
	if err := s.Store.RecordHealthCheck(ctx, in); err != nil {
		return err
	}
	c := s.collector
	c.mu.Lock()
	p := c.progress[progressID]
	p.record(time.Now(), in.Reachable)
	c.progress[progressID] = p
	c.mu.Unlock()
	return nil
}

// Each transport and each P2P shard has one budget for the lifetime of
// the collector. Protect one slot for owners and one for a first probe,
// with both classes also able to use the shared slots.
type dialBudget struct {
	shared, owner, first chan struct{}
}

type dialTarget struct {
	source storage.ProbeSource
	shard  int
}

func (c *Collector) budget(target dialTarget) *dialBudget {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.budgets[target]; b != nil {
		return b
	}
	limit := maxGRPCPollWorkers
	switch target.source {
	case storage.ProbeSourceP2P:
		limit = maxP2PWorkersPerShard
	case storage.ProbeSourceWalletHTTP:
		limit = maxWalletHTTPPollWorkers
	}
	b := &dialBudget{
		shared: make(chan struct{}, limit-2),
		owner:  make(chan struct{}, 1),
		first:  make(chan struct{}, 1),
	}
	c.budgets[target] = b
	return b
}

// A nil reserve disables that case for background work. Prefer the
// dedicated slot before competing with a different queue.
func (b *dialBudget) acquire(ctx context.Context, owner, first bool) chan struct{} {
	if ctx.Err() != nil {
		return nil
	}
	var reserve chan struct{}
	switch {
	case owner:
		reserve = b.owner
	case first:
		reserve = b.first
	}
	select {
	case reserve <- struct{}{}:
		return reserve
	default:
	}
	select {
	case <-ctx.Done():
		return nil
	case reserve <- struct{}{}:
		return reserve
	case b.shared <- struct{}{}:
		return b.shared
	}
}

func (c *Collector) waitForDial(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	if delay := c.dialJitter(); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
	}
	return ctx.Err() == nil
}

func canDial(client NodeClient, addr string) bool {
	if grpc, ok := client.(*grpcNodeClient); ok && grpc.addressMap != nil {
		_, known := grpc.addressMap[addr]
		return known
	}
	return client != nil
}

// The zero deadline represents an in-flight request. Claim the key before
// waiting for capacity, so simultaneous owned and general walks cannot
// dial the same endpoint. Cancellation never consumes a cooldown.
func (c *Collector) discoverPeers(ctx context.Context, client NodeClient, transport, addr string, n storage.Node) []DiscoveredPeer {
	if !canDial(client, addr) || ctx.Err() != nil {
		return nil
	}
	key := discoveryCooldownKey(transport, addr)
	c.mu.Lock()
	if next, exists := c.nextDiscovery[key]; exists && (next.IsZero() || time.Now().Before(next)) {
		c.mu.Unlock()
		return nil
	}
	c.nextDiscovery[key] = time.Time{}
	c.mu.Unlock()

	var next time.Time
	defer func() {
		c.mu.Lock()
		if next.IsZero() {
			delete(c.nextDiscovery, key)
		} else {
			c.nextDiscovery[key] = next
		}
		c.mu.Unlock()
	}()
	target := dialTarget{source: storage.ProbeSource(transport)}
	if target.source == storage.ProbeSourceP2P {
		target.shard = P2PShardIndex(addr, p2pShardCount(client))
	}
	slot := c.budget(target).acquire(ctx, false, false)
	if slot == nil {
		return nil
	}
	defer func() { <-slot }()
	if !c.waitForDial(ctx) {
		return nil
	}
	peers, err := client.GetPeers(ctx, addr)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return nil
	}
	next = time.Now().Add(c.discoveryInterval(n))
	if err != nil {
		log.Printf("collector: [%s] get peers for %s: %v", transport, addr, err)
		return nil
	}
	return peers
}

// One address reservation covers its transport fan-out, even if recording
// the first outcome changes which queue contains the node.
type pollJob struct {
	node      *storage.Node
	remaining int
	claimed   bool
	skipped   bool

	identityMu sync.Mutex
	confirmed  uuid.UUID
}

// Reserve at admission, not when building a queue that may take hours to
// drain. An owner promotion can then overtake still-queued background work.
func (c *Collector) claimPoll(job *pollJob) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if job.claimed || job.skipped {
		return job.claimed
	}
	n := job.node
	if c.polling[n.Address] || !c.progress[n.ID].due(*n, time.Now()) {
		job.skipped = true
		return false
	}
	c.polling[n.Address] = true
	job.claimed = true
	return true
}

func (c *Collector) releasePoll(job *pollJob) {
	c.mu.Lock()
	job.remaining--
	if job.remaining == 0 && job.claimed {
		delete(c.polling, job.node.Address)
	}
	c.mu.Unlock()
}

// poll groups due work by the resource it needs. Each group admits work
// independently, so one slow shard cannot block an idle shard or gRPC.
// Return the earliest deadline skipped because it was still cooling down.
func (c *Collector) poll(ctx context.Context, filter storage.NodeFilter) (time.Time, error) {
	if c.Storage == nil {
		return time.Time{}, errors.New("collector: Storage is not configured")
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if c.GRPCClient == nil && c.P2PClient == nil && (!c.WalletHTTPEnabled || c.WalletHTTPClient == nil) {
		return time.Time{}, nil
	}
	nodes, err := c.Storage.ListNodes(ctx, filter)
	if err != nil {
		return time.Time{}, fmt.Errorf("collector: list nodes: %w", err)
	}
	first := filter.HasHealthChecks != nil && !*filter.HasHealthChecks
	if !first {
		if err := c.restorePollProgress(ctx, nodes); err != nil {
			return time.Time{}, err
		}
	}
	shards := p2pShardCount(c.P2PClient)
	queues := make(map[dialTarget][]*pollJob)
	var earliest time.Time
	for i := range nodes {
		if ctx.Err() != nil {
			break
		}
		n := &nodes[i]
		grpc := canDial(c.GRPCClient, n.Address)
		wallet := c.WalletHTTPEnabled && c.WalletHTTPClient != nil && n.WalletHTTPPort != nil
		if !grpc && c.P2PClient == nil && !wallet {
			continue
		}
		c.mu.Lock()
		next := c.progress[n.ID].next(*n)
		active := c.polling[n.Address]
		c.mu.Unlock()
		if next.After(time.Now()) {
			if earliest.IsZero() || next.Before(earliest) {
				earliest = next
			}
			continue
		}
		if active {
			continue
		}
		job := &pollJob{node: n}
		add := func(target dialTarget) {
			job.remaining++
			queues[target] = append(queues[target], job)
		}
		if grpc {
			add(dialTarget{source: storage.ProbeSourceGRPC})
		}
		if c.P2PClient != nil {
			add(dialTarget{source: storage.ProbeSourceP2P, shard: P2PShardIndex(n.Address, shards)})
		}
		if wallet {
			add(dialTarget{source: storage.ProbeSourceWalletHTTP})
		}
	}
	var wg sync.WaitGroup
	for target, jobs := range queues {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.pollQueue(ctx, target, jobs, first)
		}()
	}
	wg.Wait()
	return earliest, ctx.Err()
}

func (c *Collector) pollQueue(ctx context.Context, target dialTarget, jobs []*pollJob, first bool) {
	budget := c.budget(target)
	var wg sync.WaitGroup
	defer wg.Wait()
	for i, job := range jobs {
		slot := budget.acquire(ctx, isPoolOwned(*job.node), first)
		if slot == nil {
			for _, pending := range jobs[i:] {
				c.releasePoll(pending)
			}
			return
		}
		if !c.claimPoll(job) {
			<-slot
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slot }()
			defer c.releasePoll(job)
			if !c.waitForDial(ctx) {
				return
			}
			n := *job.node
			store := scheduledStore{Store: c.Storage, collector: c, job: job}
			var err error
			switch target.source {
			case storage.ProbeSourceGRPC:
				err = pollTransportOnce(ctx, c.GRPCClient, store, &n, n.Address, target.source, c.OnPollResult)
			case storage.ProbeSourceP2P:
				err = pollTransportOnce(ctx, c.P2PClient, store, &n, n.Address, target.source, c.OnPollResult)
			case storage.ProbeSourceWalletHTTP:
				err = pollWalletHTTPTransportOnce(ctx, c.WalletHTTPClient, store, n, c.OnPollResult)
			}
			if err != nil && ctx.Err() == nil {
				log.Printf("collector: poll %s (%s): %v", n.Address, target.source, err)
			}
		}()
	}
}
