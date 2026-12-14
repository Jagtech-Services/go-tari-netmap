package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Jagtech-Services/go-tari-lib/v3/p2p"
)

type satellite struct {
	peers     net.Listener
	responder p2p.ResponderConfig
	metrics   net.Listener
	server    *http.Server
	scan      func(context.Context) error
	store     interface {
		Run(context.Context) error
		Close() error
	}
}

// serve owns the final flush. A signal or any failed component stops the
// others and joins all users of the queue before closing it to new writes.
func (s satellite) serve(parent context.Context) error {
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	var workers, requests sync.WaitGroup
	start := func(name string, run func(context.Context) error) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			err := run(ctx)
			if ctx.Err() == nil {
				if err == nil {
					err = errors.New("exited unexpectedly")
				}
				stop(fmt.Errorf("%s: %w", name, err))
			}
		}()
	}
	start("remote store", s.store.Run)
	start("active scanner", s.scan)
	start("P2P responder", func(ctx context.Context) error {
		return p2p.Serve(ctx, peerListener{s.peers, ctx, stop}, s.responder)
	})
	if s.metrics != nil {
		s.server.BaseContext = func(net.Listener) context.Context { return ctx }
		// Serve and Close can both return before the last handler. Track
		// connections from synchronous acceptance until handler cleanup.
		s.server.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				requests.Add(1)
			case http.StateClosed, http.StateHijacked:
				requests.Done()
			}
		}
		start("metrics server", func(context.Context) error { return s.server.Serve(s.metrics) })
	}

	<-ctx.Done()
	log.Printf("main: shutting down")
	_ = s.peers.Close()
	err := context.Cause(ctx)
	if err == context.Canceled {
		err = nil
	}
	if s.metrics != nil {
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownErr := s.server.Shutdown(drain); shutdownErr != nil {
			_ = s.server.Close()
			err = errors.Join(err, fmt.Errorf("shutdown metrics: %w", shutdownErr))
		}
	}
	workers.Wait()
	requests.Wait()
	return errors.Join(err, s.store.Close())
}

// go-tari-lib v3.1.0 Serve waits for all peers and substreams before
// returning an Accept error. Signal that error immediately and close each
// live socket on cancellation. Established sessions have no read deadline.
type peerListener struct {
	net.Listener
	ctx  context.Context
	stop context.CancelCauseFunc
}

func (l peerListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		l.stop(fmt.Errorf("accept P2P peer: %w", err))
		return nil, err
	}
	closeConn := sync.OnceValue(conn.Close)
	unregister := context.AfterFunc(l.ctx, func() { _ = closeConn() })
	return &peerConn{conn, closeConn, unregister}, nil
}

type peerConn struct {
	net.Conn
	closeConn  func() error
	unregister func() bool
}

func (c *peerConn) Close() error {
	c.unregister()
	return c.closeConn()
}
