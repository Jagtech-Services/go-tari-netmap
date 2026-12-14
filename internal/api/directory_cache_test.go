package api

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirectoryCacheBounds(t *testing.T) {
	cache := newDirectoryCache(t.Context(), time.Minute)
	now := time.Now()
	for i := 0; i <= directoryMaxEntries; i++ {
		cache.store(now, strconv.Itoa(i), []byte("page"))
	}
	if len(cache.entries) != directoryMaxEntries || cache.entries["0"] != nil {
		t.Fatalf("expected oldest page eviction, %d entries", len(cache.entries))
	}
	cache.discard(now.Add(time.Minute), 0)
	if len(cache.entries) != 0 || cache.order.Len() != 0 || cache.bytes != 0 {
		t.Fatal("expired entries retained")
	}

	// Count retained capacity even if the response's length is smaller.
	body := make([]byte, 1, directoryMaxBytes/2)
	cache.store(now, "first", body)
	cache.store(now, "second", body)
	cache.store(now, "oversized", make([]byte, 1, directoryMaxBytes))
	if len(cache.entries) != 1 || cache.entries["second"] == nil || cache.bytes != len("second")+cap(body) {
		t.Fatalf("unexpected retained pages: %d entries, %d bytes", len(cache.entries), cache.bytes)
	}
}

func TestDirectoryCacheRetry(t *testing.T) {
	cache := newDirectoryCache(t.Context(), time.Minute)
	failure := errors.New("read failed")
	calls := 0
	build := func(context.Context) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, failure
		}
		return []byte("ok"), nil
	}
	if _, err := cache.load(t.Context(), "page", build); !errors.Is(err, failure) {
		t.Fatalf("first load: %v", err)
	}
	disabled := newDirectoryCache(t.Context(), 0)
	for i, c := range []*directoryCache{cache, cache, disabled, disabled} {
		body, err := c.load(t.Context(), "page", build)
		if err != nil || string(body) != "ok" {
			t.Fatalf("load %d: got %q, %v", i, body, err)
		}
	}
	if calls != 4 {
		t.Errorf("got %d builds, want one failure, one successful fill and two uncached reads", calls)
	}
}

// Wait for the callers to have joined their reads before triggering a
// disconnect. The build functions block until the test releases them.
func waitDirectoryReaders(t *testing.T, cache *directoryCache, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		cache.mu.Lock()
		got := 0
		for _, r := range cache.reads {
			got += r.waiters
		}
		cache.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d directory callers, want %d", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDirectoryCacheSharedReadSurvivesDisconnect(t *testing.T) {
	cache := newDirectoryCache(t.Context(), time.Minute)
	first, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	finish := make(chan struct{})
	var calls atomic.Int32
	build := func(ctx context.Context) ([]byte, error) {
		calls.Add(1)
		select {
		case <-finish:
			return []byte("ok"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	result := make(chan error, 2)
	go func() {
		_, err := cache.load(first, "same page", build)
		result <- err
	}()
	waitDirectoryReaders(t, cache, 1)
	go func() {
		body, err := cache.load(t.Context(), "same page", build)
		if err == nil && string(body) != "ok" {
			err = errors.New("unexpected response body")
		}
		result <- err
	}()
	waitDirectoryReaders(t, cache, 2)
	disconnect()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("disconnect returned %v", err)
	}
	close(finish)
	if err := <-result; err != nil || calls.Load() != 1 {
		t.Fatalf("shared read: err=%v calls=%d", err, calls.Load())
	}
}

func TestDirectoryCacheBurstAndCancellation(t *testing.T) {
	cache := newDirectoryCache(t.Context(), time.Minute)
	clients, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	const n = directoryWorkers + directoryQueue
	started := make(chan struct{}, n)
	finished := make(chan struct{}, n)
	results := make(chan error, n)
	build := func(ctx context.Context) ([]byte, error) {
		started <- struct{}{}
		<-ctx.Done()
		finished <- struct{}{}
		return nil, ctx.Err()
	}
	for i := range n {
		go func() {
			_, err := cache.load(clients, strconv.Itoa(i), build)
			results <- err
		}()
	}
	waitDirectoryReaders(t, cache, n)
	for range directoryWorkers {
		<-started
	}
	if _, err := cache.load(clients, "overflow", build); !errors.Is(err, errDirectoryBusy) {
		t.Fatalf("saturated directory returned %v", err)
	}
	disconnect()
	for range n {
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled client returned %v", err)
		}
	}
	for range directoryWorkers {
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("abandoned directory query was not canceled")
		}
	}
	waitDirectoryReaders(t, cache, 0)
}
