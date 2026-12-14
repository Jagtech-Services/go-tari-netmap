// Package networkprofile applies the same network selection to the central
// collector and the satellite's scanner and responder.
package networkprofile

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Jagtech-Services/go-tari-lib/v3/p2p"
)

// GetVersion.network is a uint32 containing the Tari enum discriminant.
// These values mirror go-tari-lib/v3 v3.1.0 address/network.go (MainNet,
// Esmeralda). Its p2p/handshake.go defines the separate P2P wire values.
const (
	mainnetID   uint32 = 0x00
	esmeraldaID uint32 = 0x26
)

type Profile struct {
	Name              string // also the existing Prometheus label prefix
	P2PByte           byte
	GRPCNetworkID     uint32
	WalletHTTPEnabled bool
}

// Parse treats -network as authoritative. NETMAP_NETWORK_BYTE remains an
// optional consistency check for existing deployments. The old README gave
// Esmeralda's enum ID as its P2P byte, so accept that value only on testnet.
func Parse(name, rawByte string, walletHTTP bool) (Profile, error) {
	p := Profile{Name: name, WalletHTTPEnabled: walletHTTP}
	switch name {
	case "mainnet":
		p.P2PByte, p.GRPCNetworkID = p2p.NetworkByteMainNet, mainnetID
	case "testnet":
		if walletHTTP {
			return Profile{}, fmt.Errorf("-wallet-http-enabled requires -network mainnet")
		}
		p.P2PByte, p.GRPCNetworkID = p2p.NetworkByteEsmeralda, esmeraldaID
	case "":
		return Profile{}, fmt.Errorf("-network is required (mainnet or testnet)")
	default:
		return Profile{}, fmt.Errorf("invalid -network %q (want mainnet or testnet)", name)
	}

	if rawByte != "" {
		n, err := strconv.ParseUint(rawByte, 10, 8)
		if err != nil {
			return Profile{}, fmt.Errorf("invalid NETMAP_NETWORK_BYTE %q: %w", rawByte, err)
		}
		switch {
		case byte(n) == p.P2PByte:
		case name == "testnet" && uint32(n) == p.GRPCNetworkID:
			log.Printf("NETMAP_NETWORK_BYTE=%d is a legacy testnet alias. Using Esmeralda P2P byte %d. Remove the override or set it to %d.", n, p.P2PByte, p.P2PByte)
		default:
			return Profile{}, fmt.Errorf("NETMAP_NETWORK_BYTE=%d conflicts with -network %s (expected %d)", n, name, p.P2PByte)
		}
	}
	log.Printf("Tari network=%s P2P byte=%d expected gRPC network ID=%d", p.Name, p.P2PByte, p.GRPCNetworkID)
	return p, nil
}

// OwnedGRPCAddresses preserves direct dialing when the setting is absent.
// A supplied list scopes probes even if every entry is malformed.
func OwnedGRPCAddresses(raw string) map[string]string {
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for i, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		peer, grpc, ok := strings.Cut(pair, "=")
		peer, grpc = strings.TrimSpace(peer), strings.TrimSpace(grpc)
		if !ok || peer == "" || grpc == "" {
			log.Printf("skipping malformed NETMAP_OWNED_GRPC_ADDRESSES entry #%d (want p2pAddress=grpcAddress)", i+1)
			continue
		}
		out[peer] = grpc
	}
	return out
}
