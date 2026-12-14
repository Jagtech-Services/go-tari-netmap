package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type httpEndpoint struct {
	server   *http.Server
	listener net.Listener
	grace    time.Duration
}

// serve joins every user of storage except the router's workers, which
// remain available to in-flight requests until this function returns.
// Losing a listener also initiates shutdown, even without a signal.
func serve(ctx context.Context, endpoints []httpEndpoint, workers ...func(context.Context) error) error {
	group, ctx := errgroup.WithContext(ctx)
	for _, run := range workers {
		group.Go(func() error { return run(ctx) })
	}

	// Serve returns as soon as Shutdown closes the listener. Even Close
	// does not wait for the handlers it interrupted. Track connections from
	// acceptance until the serving goroutine has finished handling requests.
	var conns sync.WaitGroup
	for _, endpoint := range endpoints {
		srv := endpoint.server
		requests, cancel := context.WithCancel(context.WithoutCancel(ctx))
		srv.BaseContext = func(net.Listener) context.Context { return requests }
		srv.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				conns.Add(1)
			case http.StateClosed, http.StateHijacked:
				conns.Done()
			}
		}
		group.Go(func() error {
			err := srv.Serve(endpoint.listener)
			if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("serve %s: %w", endpoint.listener.Addr(), err)
		})
		group.Go(func() error {
			defer cancel()
			<-ctx.Done()
			drain, stop := context.WithTimeout(context.Background(), endpoint.grace)
			defer stop()
			if err := srv.Shutdown(drain); err != nil {
				// Cancel storage work and unblock any partial request reads.
				cancel()
				_ = srv.Close()
				return fmt.Errorf("shutdown %s: %w", endpoint.listener.Addr(), err)
			}
			return nil
		})
	}
	err := group.Wait()
	// StateNew is called synchronously by Serve before starting a connection.
	// None can arrive once every Serve call has returned.
	conns.Wait()
	return err
}
