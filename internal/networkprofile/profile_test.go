package networkprofile

import (
	"bytes"
	"log"
	"maps"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-lib/v3/p2p"
)

func TestParseNetworkProfiles(t *testing.T) {
	for _, tc := range []struct {
		network, raw string
		wallet       bool
		wire         byte
		id           uint32
	}{
		{"mainnet", "", false, 0, 0},
		{"mainnet", "0", true, 0, 0},
		{"testnet", "", false, 202, 38},
		{"testnet", "202", false, 202, 38},
		{"testnet", "38", false, 202, 38},
	} {
		t.Run(tc.network+"/"+tc.raw, func(t *testing.T) {
			var buf bytes.Buffer
			old := log.Writer()
			log.SetOutput(&buf)
			defer log.SetOutput(old)
			got, err := Parse(tc.network, tc.raw, tc.wallet)
			if err != nil || got.Name != tc.network || got.P2PByte != tc.wire || got.GRPCNetworkID != tc.id || got.WalletHTTPEnabled != tc.wallet {
				t.Fatalf("profile = %+v, err=%v", got, err)
			}
			warned := strings.Contains(buf.String(), "NETMAP_NETWORK_BYTE=38") && strings.Contains(buf.String(), "202")
			if warned != (tc.raw == "38") {
				t.Errorf("unexpected compatibility log: %s", buf.String())
			}
		})
	}
}

func TestParseRejectsWrongNetworkAndTestnetWallet(t *testing.T) {
	for _, tc := range []struct {
		network, raw string
		wallet       bool
	}{
		{"", "", false}, {"esmeralda", "", false}, {"MAINNET", "0", false},
		{"testnet", "0", false}, {"mainnet", "38", false}, {"mainnet", "202", false},
		{"testnet", "0xca", false}, {"testnet", "malformed", false}, {"mainnet", "256", false},
		{"testnet", "", true}, {"testnet", "38", true}, {"testnet", "202", true},
	} {
		if p, err := Parse(tc.network, tc.raw, tc.wallet); err == nil {
			t.Errorf("accepted %+v as %+v", tc, p)
		}
	}
}

func TestOwnedGRPCAddressesPreservesUnsetFallback(t *testing.T) {
	if m := OwnedGRPCAddresses(""); m != nil {
		t.Errorf("unset map = %#v, want nil for direct dialing", m)
	}
	for _, raw := range []string{" , ", "broken,missing=,=grpc:1"} {
		if m := OwnedGRPCAddresses(raw); m == nil || len(m) != 0 {
			t.Errorf("parse %q returned %#v, want a non-nil empty map", raw, m)
		}
	}
	got := OwnedGRPCAddresses(" p2p:1 = grpc:2, malformed, [::1]:3=[::1]:4 ")
	if !maps.Equal(got, map[string]string{"p2p:1": "grpc:2", "[::1]:3": "[::1]:4"}) {
		t.Errorf("explicit mappings = %v", got)
	}
}

type pipeListener struct{ conn net.Conn }

func (l pipeListener) Accept() (net.Conn, error) { return l.conn, nil }
func (l pipeListener) Addr() net.Addr            { return l.conn.LocalAddr() }
func (l pipeListener) Close() error              { return l.conn.Close() }

func TestListenerChecksFirstByteBeforeRealResponderHandshake(t *testing.T) {
	for _, tc := range []struct {
		network string
		sent    byte
		match   bool
	}{
		{"mainnet", 0, true}, {"testnet", 202, true},
		{"mainnet", 202, false}, {"testnet", 0, false}, {"testnet", 38, false},
	} {
		t.Run(tc.network, func(t *testing.T) {
			profile, err := Parse(tc.network, "", false)
			if err != nil {
				t.Fatal(err)
			}
			serverKey, err := p2p.GenerateRistrettoKeypair()
			if err != nil {
				t.Fatal(err)
			}
			clientKey, err := p2p.GenerateRistrettoKeypair()
			if err != nil {
				t.Fatal(err)
			}
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			l := profile.Listener(pipeListener{server})
			conn, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(2 * time.Second)
			_ = conn.SetDeadline(deadline)
			_ = client.SetDeadline(deadline)
			clientDone := make(chan error, 1)
			go func() {
				_, err := p2p.InitiatorHandshake(t.Context(), client, clientKey, tc.sent)
				clientDone <- err
			}()
			session, err := p2p.ResponderHandshake(t.Context(), conn, serverKey)
			_ = conn.Close()
			clientErr := <-clientDone
			if tc.match {
				if err != nil || clientErr != nil || !bytes.Equal(session.PeerStaticKey, clientKey.Public) {
					t.Fatalf("matching network handshake failed: %v, %v", err, clientErr)
				}
			} else if err == nil || !strings.Contains(err.Error(), "unexpected Tari P2P network byte") || clientErr == nil {
				t.Fatalf("wrong network byte %d: responder=%v initiator=%v", tc.sent, err, clientErr)
			}
		})
	}
}
