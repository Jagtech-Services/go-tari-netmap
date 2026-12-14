package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-lib/v3/p2p"
	"github.com/Jagtech-Services/go-tari-netmap/internal/networkprofile"
	"github.com/Jagtech-Services/go-tari-netmap/internal/remotestore"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestSatelliteBindFailureDoesNotAdvertiseStartup(t *testing.T) {
	var calls atomic.Int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	defer central.Close()
	t.Setenv("NETMAP_NETWORK_BYTE", "")
	t.Setenv("NETMAP_COLLECTOR_API_KEY", "fixture")
	t.Setenv("NETMAP_SEED_NODES", "")
	busy := central.Listener.Addr().String()
	for _, tc := range []struct{ name, addr, metrics, want string }{
		{"peer", busy, "", "listening on " + busy},
		{"metrics", "127.0.0.1:0", busy, "listening on -metrics-addr " + busy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags, args := flag.CommandLine, os.Args
			defer func() { flag.CommandLine, os.Args = flags, args }()
			flag.CommandLine = flag.NewFlagSet("responder", flag.ExitOnError)
			os.Args = []string{"responder", "-network", "mainnet", "-collector-name", "test",
				"-central-api-url", central.URL, "-public-tcp-addr", "/ip4/198.51.100.1/tcp/18189",
				"-addr", tc.addr, "-metrics-addr", tc.metrics}
			if err := run(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("bind error = %v, want %q", err, tc.want)
			}
			if n := calls.Load(); n != 0 {
				t.Fatalf("failed bind started remote requests: %d", n)
			}
		})
	}
}

func awaitSatellite[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for satellite")
		var zero T
		return zero
	}
}

func satelliteListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func satelliteClient(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func testSatellite(t *testing.T) satellite {
	t.Helper()
	key, err := p2p.GenerateRistrettoKeypair()
	if err != nil {
		t.Fatal(err)
	}
	profile := networkprofile.Profile{P2PByte: p2p.NetworkByteEsmeralda}
	return satellite{
		peers:     profile.Listener(satelliteListener(t)),
		responder: p2p.ResponderConfig{StaticKeypair: key, OurFeatures: p2p.FeaturesCommunicationNode},
	}
}

// Keep a real peer connected after the bounded identity exchange. Serve
// must not need the client to hang up first to leave its Yamux accept loop.
func connectSatellitePeer(t *testing.T, listener net.Listener) net.Conn {
	t.Helper()
	client := satelliteClient(t, listener)
	key, err := p2p.GenerateRistrettoKeypair()
	if err != nil {
		t.Fatal(err)
	}
	session, err := p2p.InitiatorHandshake(t.Context(), client, key, p2p.NetworkByteEsmeralda)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.ExchangeIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSatelliteFlushesAfterScannerPeerAndMetrics(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	peerStarted, metricsStarted := make(chan struct{}), make(chan struct{})
	scanStopping, metricsStopping := make(chan struct{}), make(chan struct{})
	metricsDone := make(chan struct{})
	reports := make(chan map[string][]json.RawMessage, 2)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"candidates":[]}`)
			return
		}
		select {
		case <-metricsDone:
		default:
			t.Error("final flush while metrics handler still active")
		}
		var records map[string][]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&records); err != nil {
			t.Error(err)
		}
		reports <- records
		_, _ = io.WriteString(w, `{"confirmed_nodes_applied":1,"discovered_nodes_applied":1}`)
	}))
	defer central.Close()
	store, err := remotestore.New(remotestore.Config{
		BaseURL: central.URL, APIKey: "fixture", FlushInterval: time.Hour, SelfAddresses: []string{"self.invalid:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := testSatellite(t)
	s.store = store
	s.scan = func(ctx context.Context) error {
		<-ctx.Done()
		close(scanStopping)
		<-release
		_, err := store.UpsertDiscoveredNode(t.Context(), "scanner.invalid:1", storage.DiscoverySourceP2P, nil, nil)
		return err
	}
	s.responder.OnPeerIdentity = func(_ net.Addr, key []byte, _ *p2p.PeerInfo) {
		close(peerStarted)
		<-release
		if _, err := store.UpsertConfirmedNode(t.Context(), "peer.invalid:1", key, storage.DiscoverySourceP2P); err != nil {
			t.Error(err)
		}
	}
	s.metrics = satelliteListener(t)
	s.server = &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		defer close(metricsDone)
		close(metricsStarted)
		<-r.Context().Done()
		close(metricsStopping)
		<-release
	})}
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx) }()
	connectSatellitePeer(t, s.peers)
	awaitSatellite(t, peerStarted)
	client := satelliteClient(t, s.metrics)
	if _, err := io.WriteString(client, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	awaitSatellite(t, metricsStarted)
	cancel()
	awaitSatellite(t, scanStopping)
	awaitSatellite(t, metricsStopping)
	select {
	case <-reports:
		t.Fatal("flushed before workers finished")
	default:
	}
	unblock()
	if err := awaitSatellite(t, done); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 {
		t.Fatalf("final reports = %d, want 1", len(reports))
	}
	report := <-reports
	if len(report["confirmed_nodes"]) != 1 || len(report["discovered_nodes"]) != 1 {
		t.Fatalf("final report missed an in-flight write: %s", report)
	}
}

type satelliteStoreStub struct {
	stopped chan struct{}
	closed  chan bool
}

func (s satelliteStoreStub) Run(ctx context.Context) error {
	<-ctx.Done()
	close(s.stopped)
	return nil
}

func (s satelliteStoreStub) Close() error {
	select {
	case <-s.stopped:
		s.closed <- true
	default:
		s.closed <- false
	}
	return nil
}

func TestSatelliteListenerFailureCancelsLivePeers(t *testing.T) {
	for _, name := range []string{"peer", "metrics"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := testSatellite(t)
			broken := s.peers
			if name == "metrics" {
				s.metrics, s.server = satelliteListener(t), &http.Server{}
				broken = s.metrics
			}
			store := satelliteStoreStub{make(chan struct{}), make(chan bool, 1)}
			s.store = store
			scanStopped := make(chan struct{})
			s.scan = func(ctx context.Context) error {
				<-ctx.Done()
				close(scanStopped)
				return nil
			}
			identified := make(chan struct{})
			s.responder.OnPeerIdentity = func(net.Addr, []byte, *p2p.PeerInfo) { close(identified) }
			done := make(chan error, 1)
			go func() { done <- s.serve(ctx) }()
			peer := connectSatellitePeer(t, s.peers)
			awaitSatellite(t, identified)
			if err := broken.Close(); err != nil {
				t.Fatal(err)
			}
			err := awaitSatellite(t, done)
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("listener failure: %v", err)
			}
			awaitSatellite(t, scanStopped)
			if !awaitSatellite(t, store.closed) {
				t.Fatal("store closed before its run loop exited")
			}
			if _, err := io.Copy(io.Discard, peer); err != nil {
				t.Fatalf("idle session did not close cleanly: %v", err)
			}
		})
	}
}

func TestSatelliteScannerStartupFailureStopsSiblings(t *testing.T) {
	s := testSatellite(t)
	store := satelliteStoreStub{make(chan struct{}), make(chan bool, 1)}
	s.store = store
	s.metrics, s.server = satelliteListener(t), &http.Server{}
	failure := errors.New("scanner failed to start")
	s.scan = func(context.Context) error { return failure }
	done := make(chan error, 1)
	go func() { done <- s.serve(t.Context()) }()
	if err := awaitSatellite(t, done); !errors.Is(err, failure) {
		t.Fatalf("lost startup error: %v", err)
	}
	if !awaitSatellite(t, store.closed) {
		t.Fatal("store closed before its run loop exited")
	}
	for _, l := range []net.Listener{s.peers, s.metrics} {
		conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("listener still open on %s", l.Addr())
		}
	}
}
