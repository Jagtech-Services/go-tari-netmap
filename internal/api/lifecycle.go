package api

import (
	"context"
	"sync"
)

type workerKey struct{}

type backgroundWorkers struct {
	mu sync.Mutex
	wg sync.WaitGroup
}

// WithBackgroundWorkers scopes a router and its dashboard caches to one
// lifetime without changing either handler's public constructor. Pass the
// returned context to both constructors. After HTTP shutdown, call the
// returned function to cancel and join their workers before closing storage.
func WithBackgroundWorkers(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	w := &backgroundWorkers{}
	return context.WithValue(ctx, workerKey{}, w), func() {
		// Serialize cancellation with lazy cache and directory worker admission.
		w.mu.Lock()
		cancel()
		w.mu.Unlock()
		w.wg.Wait()
	}
}

func startWorker(ctx context.Context, work func()) bool {
	workers, _ := ctx.Value(workerKey{}).(*backgroundWorkers)
	if workers != nil {
		workers.mu.Lock()
		defer workers.mu.Unlock()
	}
	if ctx.Err() != nil {
		return false
	}
	if workers == nil {
		go work()
		return true
	}
	workers.wg.Add(1)
	go func() {
		defer workers.wg.Done()
		work()
	}()
	return true
}
