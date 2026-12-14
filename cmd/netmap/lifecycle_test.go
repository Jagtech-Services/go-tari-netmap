package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func awaitDrain[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shutdown")
		var zero T
		return zero
	}
}

func testEndpoint(t *testing.T, grace time.Duration, handler http.HandlerFunc) (httpEndpoint, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: handler}
	draining := make(chan struct{})
	srv.RegisterOnShutdown(func() { close(draining) })
	return httpEndpoint{srv, ln, grace}, draining
}

// Expect: 100-continue gives a handshake with a real handler reading a
// partially sent body. Finish the request only after Shutdown has started.
func beginBody(t *testing.T, endpoint httpEndpoint) func() {
	t.Helper()
	conn, err := net.DialTimeout("tcp", endpoint.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	check := func(want int) {
		t.Helper()
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("got HTTP %d, want %d", response.StatusCode, want)
		}
	}
	check(http.StatusContinue)
	return func() {
		t.Helper()
		if _, err := io.WriteString(conn, "{}"); err != nil {
			t.Fatal(err)
		}
		check(http.StatusBadRequest)
	}
}

func TestServeDrainsRequestsAndWorkers(t *testing.T) {
	for _, name := range []string{"public", "public+metrics"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var endpoints []httpEndpoint
			var draining []<-chan struct{}
			var workers []func(context.Context) error
			count := 1
			if name == "public+metrics" {
				count++
			}
			stopping := make(chan struct{}, count)
			finished := make(chan struct{}, count)
			for range count {
				endpoint, started := testEndpoint(t, 5*time.Second, func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != "{}" || r.Context().Err() != nil {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					w.WriteHeader(http.StatusBadRequest)
				})
				endpoints = append(endpoints, endpoint)
				draining = append(draining, started)
				workers = append(workers, func(ctx context.Context) error {
					<-ctx.Done()
					stopping <- struct{}{}
					<-release
					finished <- struct{}{}
					return nil
				})
			}
			done := make(chan error, 1)
			go func() { done <- serve(ctx, endpoints, workers...) }()
			var finish []func()
			for _, endpoint := range endpoints {
				finish = append(finish, beginBody(t, endpoint))
			}
			cancel()
			for _, started := range draining {
				awaitDrain(t, started)
				awaitDrain(t, stopping)
			}
			for _, respond := range finish {
				respond()
			}
			select {
			case err := <-done:
				t.Fatalf("returned before collector or metrics worker exited: %v", err)
			default:
			}
			unblock()
			if err := awaitDrain(t, done); err != nil {
				t.Fatal(err)
			}
			if len(finished) != count {
				t.Fatal("missing worker completion")
			}
		})
	}
}

func TestServeTimeoutCancelsAndJoinsHandler(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	endpoint, _ := testEndpoint(t, 10*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusContinue)
		<-r.Context().Done()
		close(canceled)
		<-release
	})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, []httpEndpoint{endpoint}) }()
	beginBody(t, endpoint)
	cancel()
	awaitDrain(t, canceled)
	select {
	case err := <-done:
		t.Fatalf("returned before handler cleanup: %v", err)
	default:
	}
	unblock()
	if err := awaitDrain(t, done); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected expired grace period, got %v", err)
	}
}

func TestServeListenerFailureStopsSiblings(t *testing.T) {
	broken, _ := testEndpoint(t, time.Second, nil)
	if err := broken.listener.Close(); err != nil {
		t.Fatal(err)
	}
	other, draining := testEndpoint(t, time.Second, nil)
	done := make(chan error, 1)
	workerDone := make(chan struct{})
	go func() {
		done <- serve(t.Context(), []httpEndpoint{other, broken}, func(ctx context.Context) error {
			<-ctx.Done()
			close(workerDone)
			return nil
		})
	}()
	if err := awaitDrain(t, done); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("lost listener error: %v", err)
	}
	awaitDrain(t, draining)
	awaitDrain(t, workerDone)
}
