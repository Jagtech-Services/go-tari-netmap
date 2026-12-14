package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/networkprofile"
)

func TestNetworkSelectionBeforeResponderIdentity(t *testing.T) {
	// A malformed local key file stops valid profiles before any listener or
	// scanner can start. Invalid profiles must stop before opening this file.
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETMAP_COLLECTOR_API_KEY", "local-fixture")
	for _, tc := range []struct{ network, raw, want string }{
		{"testnet", "invalid", "invalid NETMAP_NETWORK_BYTE"},
		{"testnet", "0", "conflicts with -network testnet"},
		{"mainnet", "202", "conflicts with -network mainnet"},
		{"mainnet", "", "setting up static keypair"},
		{"testnet", "", "setting up static keypair"},
		{"testnet", "38", "setting up static keypair"},
	} {
		t.Run(tc.network+"/"+tc.raw, func(t *testing.T) {
			t.Setenv("NETMAP_NETWORK_BYTE", tc.raw)
			flags, args := flag.CommandLine, os.Args
			defer func() { flag.CommandLine, os.Args = flags, args }()
			flag.CommandLine = flag.NewFlagSet("responder", flag.ExitOnError)
			os.Args = []string{"responder", "-network", tc.network, "-key", path,
				"-public-tcp-addr", "/ip4/198.51.100.10/tcp/18189", "-central-api-url", "https://central.example", "-collector-name", "test"}
			if err := run(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestActiveScannerKeepsDirectGRPCWhenUnset(t *testing.T) {
	t.Setenv("NETMAP_OWNED_GRPC_ADDRESSES", "")
	profile, err := networkprofile.Parse("mainnet", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if m := scannerConfigFromEnv(profile).grpcAddresses; m != nil {
		t.Fatalf("unset map = %#v, want nil for direct dialing", m)
	}
}

func TestActiveScannerUsesResolvedNetworkAndScopedGRPC(t *testing.T) {
	t.Setenv("NETMAP_OWNED_GRPC_ADDRESSES", "seed:1=known:2")
	t.Setenv("NETMAP_SOCKS_PROXY_ADDRS", "")
	t.Setenv("NETMAP_SOCKS_PROXY_ADDR", "")
	for _, tc := range []struct {
		name, raw string
		want      byte
	}{
		{"mainnet", "", 0}, {"testnet", "", 202}, {"testnet", "38", 202}, {"testnet", "202", 202},
	} {
		t.Run(tc.name+"/"+tc.raw, func(t *testing.T) {
			profile, err := networkprofile.Parse(tc.name, tc.raw, false)
			if err != nil {
				t.Fatal(err)
			}
			cfg := scannerConfigFromEnv(profile)
			metrics, err := newResponderMetrics(profile.Name)
			if err != nil {
				t.Fatal(err)
			}
			scanner := newActiveScanner(nil, metrics, cfg)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := scanner.GRPCClient.GetInfo(ctx, "unknown:1"); !errors.Is(err, collector.ErrGRPCAddressUnknown) {
				t.Fatalf("unmapped target = %v", err)
			}

			// Observe the first byte the real P2P client sends, then close
			// immediately. No daemon, identity exchange or peer list needed.
			l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			deadline := time.Now().Add(3 * time.Second)
			_ = l.SetDeadline(deadline)
			probeCtx, stop := context.WithDeadline(t.Context(), deadline)
			defer stop()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = scanner.P2PClient.GetPeers(probeCtx, l.Addr().String())
			}()
			conn, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(deadline)
			var wire [1]byte
			_, err = io.ReadFull(conn, wire[:])
			_ = conn.Close()
			<-done
			if err != nil || wire[0] != tc.want {
				t.Errorf("actual P2P byte = %d, err %v, want %d", wire[0], err, tc.want)
			}
		})
	}
}
