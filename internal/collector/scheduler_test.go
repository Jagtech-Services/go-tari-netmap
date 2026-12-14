package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// These partition and progress tests need a node whose previous poll
// has actually expired, including when the collector has just started.
func recordDueFailure(t *testing.T, ctx context.Context, id uuid.UUID) {
	t.Helper()
	conn, err := pgx.Connect(ctx, testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `WITH n AS (
		UPDATE nodes SET first_seen = now() - interval '2 hours' WHERE id = $1 RETURNING id
	) INSERT INTO node_health(node_id, ts, reachable, probe_source)
		SELECT id, now() - interval '1 hour', false, 'grpc' FROM n`, id); err != nil {
		t.Fatal(err)
	}
}

type schedulerClient struct {
	shards int
	info   func(context.Context, string) (NodeInfo, error)
	peers  func(context.Context, string) ([]DiscoveredPeer, error)
}

func (s schedulerClient) ShardCount() int { return max(1, s.shards) }
func (s schedulerClient) GetInfo(ctx context.Context, addr string) (NodeInfo, error) {
	return s.info(ctx, addr)
}
func (s schedulerClient) GetPeers(ctx context.Context, addr string) ([]DiscoveredPeer, error) {
	return s.peers(ctx, addr)
}

type schedulerStore struct {
	storage.Store
	list    func(storage.NodeFilter) []storage.Node
	history func([]uuid.UUID) map[uuid.UUID][]storage.HealthCheck
	record  func(storage.HealthCheckInput) error
}

func (s schedulerStore) ListNodes(_ context.Context, f storage.NodeFilter) ([]storage.Node, error) {
	return s.list(f), nil
}
func (s schedulerStore) GetNodeHistoryForNodes(_ context.Context, ids []uuid.UUID, limit int) (map[uuid.UUID][]storage.HealthCheck, error) {
	if s.history == nil {
		return nil, nil
	}
	return s.history(ids), nil
}
func (s schedulerStore) RecordHealthCheck(_ context.Context, h storage.HealthCheckInput) error {
	return s.record(h)
}
func (s schedulerStore) UpsertDiscoveredNode(_ context.Context, addr string, _ storage.DiscoverySource, _ map[string]any, _ *string) (storage.Node, error) {
	return storage.Node{Address: addr}, nil
}

func schedulerNode(addr string) storage.Node {
	return storage.Node{ID: uuid.New(), Address: addr, FirstSeen: time.Now().Add(-24 * time.Hour)}
}

func TestSchedulerLocalHistoryCompletionAndRestart(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	owner, err := store.UpsertDiscoveredNode(ctx, "owner.invalid:1", storage.DiscoverySourceP2P, map[string]any{"owner": "fixture"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.UpsertDiscoveredNode(ctx, "other.invalid:1", storage.DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	// One candidate finished a week of backoff. The other is due for
	// its third attempt. Recent remote successes must not postpone them.
	if _, err := conn.Exec(ctx, `UPDATE nodes SET first_seen = now() - interval '12 days'`); err != nil {
		t.Fatal(err)
	}
	other, err = store.GetNode(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO node_health(node_id, ts, reachable, probe_source, reported_by_collector)
		VALUES ($1,now()-interval '10 days',false,'p2p',NULL),
		       ($1,now()-interval '9 days',false,'p2p',NULL),
		       ($1,now()-interval '8 days',false,'p2p',NULL),
		       ($2,now()-interval '60 minutes',false,'p2p',NULL),
		       ($2,now()-interval '30 minutes',false,'p2p',NULL),
		       ($1,now(),true,'p2p','satellite'),
		       ($2,now(),true,'p2p','satellite')`, owner.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	client := schedulerClient{info: func(_ context.Context, addr string) (NodeInfo, error) {
		calls.Add(1)
		if addr == owner.Address {
			return NodeInfo{Reachable: true, PublicKey: []byte("fixture-key")}, nil
		}
		// The caller is still live. This is an actual transport timeout.
		return NodeInfo{}, context.DeadlineExceeded
	}}
	for pass := 0; pass < 2; pass++ {
		c := New(Config{})
		c.Storage, c.P2PClient = store, client
		if err := c.PollUnconfirmed(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.PollOwnedConfirmed(ctx); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 2 {
			t.Fatalf("pass %d: expected exactly two attempts across restart, got %d", pass, calls.Load())
		}
		confirmed, err := store.GetNode(ctx, owner.ID)
		if err != nil || confirmed.PublicKey == nil {
			t.Fatalf("missing promotion: %v", err)
		}
		for _, tc := range []struct {
			n     storage.Node
			delay time.Duration
		}{{confirmed, PollIntervalPoolOwned}, {other, PollIntervalLikelyDead}} {
			p := c.progress[tc.n.ID]
			if p.last.IsZero() || p.due(tc.n, p.last.Add(tc.delay-time.Second)) || !p.due(tc.n, p.last.Add(tc.delay)) {
				t.Fatalf("pass %d: incorrect clock for %s, got %+v, want interval %s", pass, tc.n.Address, p, tc.delay)
			}
		}
	}
}

func TestSchedulerBatchesHistoryAndKeepsWarmState(t *testing.T) {
	nodes := make([]storage.Node, 4097)
	for i := range nodes {
		nodes[i] = schedulerNode(fmt.Sprintf("%d.invalid:1", i))
	}
	var batches, calls atomic.Int32
	c := New(Config{})
	c.Storage = schedulerStore{
		list: func(storage.NodeFilter) []storage.Node { return nodes },
		history: func(ids []uuid.UUID) map[uuid.UUID][]storage.HealthCheck {
			batches.Add(1)
			out := make(map[uuid.UUID][]storage.HealthCheck, len(ids))
			for _, id := range ids {
				out[id] = []storage.HealthCheck{{Timestamp: time.Now()}}
			}
			return out
		},
		record: func(storage.HealthCheckInput) error { return nil },
	}
	c.P2PClient = schedulerClient{info: func(context.Context, string) (NodeInfo, error) { calls.Add(1); return NodeInfo{}, nil }}
	for range 2 {
		if err := c.PollUnconfirmed(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if batches.Load() != 3 || calls.Load() != 0 {
		t.Fatalf("history batches=%d, dials=%d", batches.Load(), calls.Load())
	}
}

func TestSchedulerOwnedLoopHonorsRemainingCooldown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	n := schedulerNode("promoted.invalid:1")
	n.PublicKey = n.ID[:]
	n.Tags = map[string]any{"owner": "fixture"}
	c := New(Config{})
	deadline := time.Now().Add(150 * time.Millisecond)
	c.progress[n.ID] = pollProgress{last: deadline.Add(-PollIntervalPoolOwned)}
	c.Storage = schedulerStore{
		list:   func(storage.NodeFilter) []storage.Node { return []storage.Node{n} },
		record: func(storage.HealthCheckInput) error { return nil },
	}
	dialed := make(chan time.Time, 1)
	c.P2PClient = schedulerClient{info: func(context.Context, string) (NodeInfo, error) {
		dialed <- time.Now()
		return NodeInfo{Reachable: true}, nil
	}}
	done := make(chan struct{})
	go func() { c.runOwnedConfirmedPollLoop(ctx, PollIntervalPoolOwned); close(done) }()
	select {
	case at := <-dialed:
		if at.Before(deadline) {
			t.Errorf("owner polled before its deadline")
		}
	case <-ctx.Done():
		t.Error("owner had to wait another complete cycle")
	}
	cancel()
	<-done
}

func TestSchedulerOnlyAdvancesOnAcceptedWrite(t *testing.T) {
	n := schedulerNode("one.invalid:1")
	c := New(Config{})
	var writes int
	var committed time.Time
	c.Storage = schedulerStore{
		list: func(storage.NodeFilter) []storage.Node { return []storage.Node{n} },
		record: func(storage.HealthCheckInput) error {
			writes++
			if writes == 1 {
				return errors.New("temporary recording error")
			}
			committed = time.Now()
			return nil
		},
	}
	c.P2PClient = schedulerClient{info: func(context.Context, string) (NodeInfo, error) { return NodeInfo{Reachable: true}, nil }}
	for range 3 {
		if err := c.PollUnconfirmed(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 2 || c.progress[n.ID].last.Before(committed) {
		t.Fatalf("writes=%d, clock=%v, accepted=%v", writes, c.progress[n.ID].last, committed)
	}
}

func TestSchedulerSharedShardBudgetAndCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c := New(Config{})
	var attempted, completed, writes, observed atomic.Int32
	entered := make(chan string, 4*maxP2PWorkersPerShard)
	c.Storage = schedulerStore{
		list: func(f storage.NodeFilter) []storage.Node {
			label := "generic"
			if f.Owned != nil && *f.Owned {
				label = "owner"
			}
			if f.HasHealthChecks != nil {
				if *f.HasHealthChecks {
					label = "unconfirmed"
				} else {
					label = "first"
				}
			}
			nodes := make([]storage.Node, 4*maxP2PWorkersPerShard)
			for i := range nodes {
				n := schedulerNode(fmt.Sprintf("%s-%d.invalid:1", label, i))
				if *f.Confirmed {
					n.PublicKey = n.ID[:]
				}
				if label == "owner" {
					n.Tags = map[string]any{"owner": "fixture"}
				}
				nodes[i] = n
			}
			return nodes
		},
		record: func(storage.HealthCheckInput) error { writes.Add(1); return nil },
	}
	c.OnPollResult = func(storage.ProbeSource, bool) { observed.Add(1) }
	c.P2PClient = schedulerClient{info: func(ctx context.Context, addr string) (NodeInfo, error) {
		attempted.Add(1)
		defer completed.Add(1)
		entered <- addr
		<-ctx.Done()
		return NodeInfo{}, ctx.Err()
	}}
	done := make(chan error, 4)
	start := func(poll func(context.Context) error) { go func() { done <- poll(ctx) }() }
	start(c.PollGenericConfirmed)
	start(c.PollUnconfirmed)
	for range maxP2PWorkersPerShard - 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("background calls did not fill shared slots")
		}
	}
	for _, tc := range []struct {
		prefix string
		poll   func(context.Context) error
	}{{"owner-", c.PollOwnedConfirmed}, {"first-", c.PollNeverContacted}} {
		start(tc.poll)
		select {
		case addr := <-entered:
			if !strings.HasPrefix(addr, tc.prefix) {
				t.Fatalf("lost reserved slot for %s, got %s", tc.prefix, addr)
			}
		case <-ctx.Done():
			t.Fatalf("no reserved slot for %s", tc.prefix)
		}
	}
	cancel()
	for range 4 {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("poll returned %v", err)
		}
	}
	if attempted.Load() != maxP2PWorkersPerShard || completed.Load() != attempted.Load() || writes.Load() != 0 || observed.Load() != 0 || len(c.polling) != 0 {
		t.Fatalf("attempts=%d completions=%d writes=%d observed=%d reservations=%d", attempted.Load(), completed.Load(), writes.Load(), observed.Load(), len(c.polling))
	}
}

func TestSchedulerIdleShardCanProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var nodes []storage.Node
	for i := 0; ; i++ {
		n := schedulerNode(fmt.Sprintf("%d.invalid:1", i))
		shard := P2PShardIndex(n.Address, 2)
		if len(nodes) <= maxP2PWorkersPerShard && shard != 0 || len(nodes) > maxP2PWorkersPerShard && shard != 1 {
			continue
		}
		nodes = append(nodes, n)
		if shard == 1 {
			break
		}
	}
	c := New(Config{})
	c.Storage = schedulerStore{
		list:   func(storage.NodeFilter) []storage.Node { return nodes },
		record: func(storage.HealthCheckInput) error { return nil },
	}
	idle := make(chan struct{})
	c.P2PClient = schedulerClient{shards: 2, info: func(ctx context.Context, addr string) (NodeInfo, error) {
		if P2PShardIndex(addr, 2) == 1 {
			close(idle)
		}
		<-ctx.Done()
		return NodeInfo{}, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() { done <- c.PollNeverContacted(ctx) }()
	select {
	case <-idle:
	case <-ctx.Done():
		t.Fatal("a saturated shard blocked an idle one")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("poll returned %v", err)
	}
}

func TestSchedulerDiscoveryClaimIsAtomic(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c := New(Config{SeedNodes: []string{"seed.invalid:1"}})
	c.Storage = schedulerStore{list: func(storage.NodeFilter) []storage.Node { return nil }}
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	c.P2PClient = schedulerClient{peers: func(ctx context.Context, _ string) ([]DiscoveredPeer, error) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return nil, nil
	}}
	done := make(chan error, 1)
	go func() { done <- c.Discover(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first walk never started")
	}
	if err := c.DiscoverOwned(ctx); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := c.DiscoverOwned(ctx); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one call during and after concurrent walks, got %d", calls.Load())
	}
}

func TestSchedulerCancellationStopsJitterAndSkipsUnmappedGRPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	n := schedulerNode("one.invalid:1")
	c := New(Config{DialJitter: time.Hour})
	c.Storage = schedulerStore{list: func(storage.NodeFilter) []storage.Node { return []storage.Node{n} }}
	c.GRPCClient = NewGRPCClientWithAddressMap(map[string]string{})
	if err := c.PollNeverContacted(ctx); err != nil {
		t.Fatal(err)
	}
	if len(c.budgets) != 0 {
		t.Fatal("unmapped gRPC entered a worker queue")
	}
	c.P2PClient = schedulerClient{}
	done := make(chan error, 1)
	go func() { done <- c.PollNeverContacted(ctx) }()
	for {
		c.mu.Lock()
		active := len(c.budgets) > 0
		c.mu.Unlock()
		if active {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("worker never admitted")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || len(c.polling) != 0 {
			t.Fatalf("poll cancellation returned %v, reservations=%d", err, len(c.polling))
		}
	case <-time.After(time.Second):
		t.Fatal("jitter did not honor cancellation")
	}
}

func TestSchedulerCanceledPollOnceSkipsHealthAndRemainingTransports(t *testing.T) {
	for _, wallet := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		n := schedulerNode("one.invalid:1")
		port := 9000
		n.WalletHTTPPort = &port
		client := schedulerClient{info: func(ctx context.Context, _ string) (NodeInfo, error) {
			cancel()
			return NodeInfo{}, ctx.Err()
		}}
		var grpc, p2p NodeClient
		if !wallet {
			grpc = client
			p2p = schedulerClient{}
		}
		err := PollOnce(ctx, grpc, p2p, client, schedulerStore{}, n, func(storage.ProbeSource, bool) { t.Error("local cancellation recorded as an attempt") })
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("poll returned %v", err)
		}
	}
}
