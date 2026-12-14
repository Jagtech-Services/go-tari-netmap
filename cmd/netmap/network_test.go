package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
)

// Run the actual startup path in a subprocess because main uses log.Fatalf.
// A deliberately malformed DSN is the stop point for valid profiles. No
// branch can connect to a database or start a server.
func TestNetworkSelectionBeforeStorage(t *testing.T) {
	if os.Getenv("NETMAP_TEST_NETWORK_STARTUP") == "1" {
		os.Args = append([]string{"netmap"}, flag.Args()...)
		flag.CommandLine = flag.NewFlagSet("netmap", flag.ExitOnError)
		main()
		return
	}
	for _, tc := range []struct {
		name, raw string
		args      []string
		want      string
	}{
		{"conflict", "0", []string{"-network", "testnet"}, "conflicts with -network testnet"},
		{"bad byte", "invalid", []string{"-network", "mainnet"}, "invalid NETMAP_NETWORK_BYTE"},
		{"testnet wallet", "38", []string{"-network", "testnet", "-wallet-http-enabled"}, "-wallet-http-enabled requires -network mainnet"},
		{"mainnet wallet", "", []string{"-network", "mainnet", "-wallet-http-enabled"}, "failed to connect to storage"},
		{"testnet inferred", "", []string{"-network", "testnet"}, "failed to connect to storage"},
		{"testnet legacy", "38", []string{"-network", "testnet"}, "failed to connect to storage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-test.run=^TestNetworkSelectionBeforeStorage$", "--"}, tc.args...)
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = []string{"TZ=UTC", "NETMAP_TEST_NETWORK_STARTUP=1", "NETMAP_DATABASE_URL=postgres://%zz", "NETMAP_NETWORK_BYTE=" + tc.raw}
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("startup = %q %v, want %q", out, err, tc.want)
			}
			if tc.name == "testnet legacy" && !strings.Contains(string(out), "Esmeralda P2P byte 202") {
				t.Errorf("legacy setting was not explained: %s", out)
			}
		})
	}
}

func TestUnmappedGRPCIsSkippedByCentral(t *testing.T) {
	for _, raw := range []string{"malformed", "seed:1=known:2"} {
		client := collector.NewGRPCClientWithAddressMap(parseOwnedGRPCAddresses(raw))
		ctx, cancel := context.WithCancel(t.Context())
		cancel() // even a regression must never start an outbound RPC
		if _, err := client.GetInfo(ctx, "unknown:1"); !errors.Is(err, collector.ErrGRPCAddressUnknown) {
			t.Errorf("unmapped GetInfo with %q = %v", raw, err)
		}
		if _, err := client.GetPeers(ctx, "unknown:1"); !errors.Is(err, collector.ErrGRPCAddressUnknown) {
			t.Errorf("unmapped GetPeers with %q = %v", raw, err)
		}
	}
}
