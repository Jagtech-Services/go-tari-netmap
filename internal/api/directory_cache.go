package api

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// The directory has an open-ended key space. Limit both the number of
	// pages and the memory held by variable-size keys, labels and locations.
	directoryMaxEntries = 256
	directoryMaxBytes   = 8 << 20

	// A walk over distinct pages must leave capacity for other DB users.
	// Allow a burst to wait for a slot. Requests sharing a page take one slot.
	directoryWorkers = 4
	directoryQueue   = 64
	directoryTimeout = 15 * time.Second
)

var errDirectoryBusy = errors.New("directory temporarily busy")

type directoryEntry struct {
	key       string
	body      []byte
	expiresAt time.Time
}

type directoryRead struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	body    []byte
	err     error
}

// directoryCache keeps immutable JSON pages ordered by expiry. It also
// coalesces identical reads. The shared query belongs to all current callers,
// so one disconnect cannot fail another caller or leave abandoned work queued.
type directoryCache struct {
	ctx   context.Context
	ttl   time.Duration
	slots chan struct{}

	mu      sync.Mutex
	entries map[string]*list.Element
	order   list.List
	bytes   int
	reads   map[string]*directoryRead
}

func newDirectoryCache(ctx context.Context, ttl time.Duration) *directoryCache {
	return &directoryCache{
		ctx: ctx, ttl: ttl,
		slots:   make(chan struct{}, directoryWorkers),
		entries: make(map[string]*list.Element),
		reads:   make(map[string]*directoryRead),
	}
}

// discard and store run with mu held. All entries use the same TTL, so
// the oldest insertion expires first. Reclaim expired keys on use without
// creating a timer or goroutine per page.
func (c *directoryCache) discard(now time.Time, incoming int) {
	for c.order.Len() > 0 {
		e := c.order.Front()
		entry := e.Value.(directoryEntry)
		if now.Before(entry.expiresAt) && c.bytes+incoming <= directoryMaxBytes &&
			(incoming == 0 || len(c.entries) < directoryMaxEntries) {
			break
		}
		c.order.Remove(e)
		delete(c.entries, entry.key)
		c.bytes -= len(entry.key) + cap(entry.body)
	}
}

func (c *directoryCache) store(now time.Time, key string, body []byte) {
	size := len(key) + cap(body)
	if c.ttl <= 0 || size > directoryMaxBytes {
		return
	}
	c.discard(now, size)
	c.entries[key] = c.order.PushBack(directoryEntry{key, body, now.Add(c.ttl)})
	c.bytes += size
}

func (c *directoryCache) load(ctx context.Context, key string, build func(context.Context) ([]byte, error)) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.discard(time.Now(), 0)
	if e := c.entries[key]; e != nil {
		c.mu.Unlock()
		return e.Value.(directoryEntry).body, nil
	}
	read := c.reads[key]
	if read == nil {
		if len(c.reads) >= directoryWorkers+directoryQueue {
			c.mu.Unlock()
			return nil, errDirectoryBusy
		}
		work, cancel := context.WithTimeout(c.ctx, directoryTimeout)
		read = &directoryRead{done: make(chan struct{}), cancel: cancel}
		c.reads[key] = read
		if !startWorker(work, func() { c.fill(work, key, read, build) }) {
			delete(c.reads, key)
			c.mu.Unlock()
			cancel()
			return nil, work.Err()
		}
	}
	read.waiters++
	c.mu.Unlock()

	select {
	case <-read.done:
		return read.body, read.err
	case <-ctx.Done():
		c.mu.Lock()
		read.waiters--
		if read.waiters == 0 && c.reads[key] == read {
			delete(c.reads, key)
			read.cancel()
		}
		c.mu.Unlock()
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	}
}

func (c *directoryCache) fill(ctx context.Context, key string, read *directoryRead, build func(context.Context) ([]byte, error)) {
	defer read.cancel()
	select {
	case c.slots <- struct{}{}:
		if ctx.Err() == nil {
			read.body, read.err = build(ctx)
		}
		<-c.slots
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		read.err = err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	// The last waiter may have left and a later caller started a new read.
	if c.reads[key] == read {
		delete(c.reads, key)
		if read.err == nil {
			c.store(time.Now(), key, read.body)
		}
	}
	close(read.done)
}
