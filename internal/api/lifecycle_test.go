package api

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func awaitWorker[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker")
		var zero T
		return zero
	}
}

func TestBackgroundWorkersJoinColdReads(t *testing.T) {
	for _, name := range []string{"cache", "directory"} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := WithBackgroundWorkers(t.Context())
			started := make(chan struct{})
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			// Simulate DB cleanup that outlives the last caller.
			read := func(work context.Context) ([]byte, error) {
				close(started)
				<-work.Done()
				<-release
				return nil, work.Err()
			}
			cache := NewBackgroundCache(ctx, "test", time.Minute, read)
			directory := newDirectoryCache(ctx, time.Minute)
			result := make(chan error, 1)
			go func() {
				if name == "cache" {
					_, err := cache.Get(t.Context())
					result <- err
				} else {
					_, err := directory.load(t.Context(), "page", read)
					result <- err
				}
			}()
			awaitWorker(t, started)
			joined := make(chan struct{})
			go func() {
				stop()
				close(joined)
			}()
			if err := awaitWorker(t, result); !errors.Is(err, context.Canceled) {
				t.Fatalf("cold read after cancellation: %v", err)
			}
			select {
			case <-joined:
				t.Fatal("returned before the refresh released storage")
			default:
			}
			unblock()
			awaitWorker(t, joined)
			if startWorker(ctx, func() {}) {
				t.Fatal("admitted worker after shutdown")
			}
			if _, err := cache.Get(t.Context()); !errors.Is(err, context.Canceled) {
				t.Fatalf("cold cache after shutdown: %v", err)
			}
		})
	}
}

type shutdownProbe struct {
	collector.NodeClient
	started  chan context.Context
	release  chan struct{}
	attempts atomic.Int32
}

func (p *shutdownProbe) GetInfo(ctx context.Context, _ string) (collector.NodeInfo, error) {
	if p.attempts.Add(1) == 1 {
		p.started <- ctx
		<-ctx.Done()
		<-p.release
	}
	return collector.NodeInfo{}, ctx.Err()
}

type shutdownStore struct {
	storage.Store
	writes atomic.Int32
}

func (s *shutdownStore) RecordSubmissionProbeResult(context.Context, uuid.UUID, bool) error {
	s.writes.Add(1)
	return nil
}

func (s *shutdownStore) RecordWalletSubmissionProbeResult(context.Context, uuid.UUID, bool) error {
	s.writes.Add(1)
	return nil
}

func TestProbeWorkersCancelCurrentAndDiscardBacklog(t *testing.T) {
	for _, name := range []string{"node", "wallet"} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := WithBackgroundWorkers(t.Context())
			pool := newAsyncProbePool(ctx, 1, 1)
			client := &shutdownProbe{started: make(chan context.Context, 1), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(client.release) })
			defer unblock()
			store := &shutdownStore{}
			job := func(work context.Context) {
				if name == "node" {
					probeSubmission(work, store, client, client, uuid.Nil, "node.test:1")
				} else {
					probeWalletSubmission(work, store, client, uuid.Nil, "wallet.test", 2)
				}
			}
			pool.Submit(job)
			work := awaitWorker(t, client.started)
			if deadline, ok := work.Deadline(); !ok || time.Until(deadline) > asyncCheckTimeout {
				t.Fatal("probe timeout missing")
			}
			pool.Submit(job)
			if len(pool.jobs) != 1 {
				t.Fatal("did not exercise queued probe")
			}
			joined := make(chan struct{})
			go func() {
				stop()
				close(joined)
			}()
			awaitWorker(t, work.Done())
			select {
			case <-joined:
				t.Fatal("shutdown did not join in-flight probe")
			default:
			}
			unblock()
			awaitWorker(t, joined)
			if calls, writes := client.attempts.Load(), store.writes.Load(); calls != 1 || writes != 0 {
				t.Fatalf("canceled probe made %d calls and %d writes, want 1 call and no write", calls, writes)
			}
		})
	}
}
