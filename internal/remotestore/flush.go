package remotestore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The wire types below mirror internal/api/collector_report.go's collectorReportRequest/
// collectorReportResponse field-for-field (by JSON tag, not by importing that package --
// internal/api is a much larger dependency than this store needs, and keeping the wire
// contract as plain, independently-defined JSON tags on both ends is standard practice for an
// HTTP API boundary; internal/remotestore's own test suite exercises this contract end-to-end
// against a real internal/api-backed httptest.Server to catch drift between the two).

type reportWireRequest struct {
	SelfIdentity    []string                   `json:"self_identity"`
	ConfirmedNodes  []reportWireConfirmedNode  `json:"confirmed_nodes"`
	DiscoveredNodes []reportWireDiscoveredNode `json:"discovered_nodes"`
	HealthChecks    []reportWireHealthCheck    `json:"health_checks"`
	PeerEdges       []reportWirePeerEdge       `json:"peer_edges"`
}

type reportWireConfirmedNode struct {
	Address         string `json:"address"`
	PublicKey       string `json:"public_key"`
	DiscoverySource string `json:"discovery_source"`
}

type reportWireDiscoveredNode struct {
	Address string `json:"address"`
}

// observation identifies a measurement independently of its payload, the node
// it resolves to, and any batching or retries. Older servers ignore both fields.
type observation struct {
	EventID    uuid.UUID `json:"event_id"`
	ObservedAt time.Time `json:"observed_at"`
}

type reportWireHealthCheck struct {
	observation
	Address               string     `json:"address"`
	Reachable             bool       `json:"reachable"`
	ProbeSource           string     `json:"probe_source"`
	Height                *int64     `json:"height,omitempty"`
	ChainTipHeight        *int64     `json:"chain_tip_height,omitempty"`
	Version               *string    `json:"version,omitempty"`
	LatencyMS             *int       `json:"latency_ms,omitempty"`
	RxtHashrate           *float64   `json:"rxt_hashrate,omitempty"`
	C29Hashrate           *float64   `json:"c29_hashrate,omitempty"`
	Sha3xHashrate         *float64   `json:"sha3x_hashrate,omitempty"`
	PeerIdentityUpdatedAt *time.Time `json:"peer_identity_updated_at,omitempty"`
}

type reportWirePeerEdge struct {
	observation
	FromAddress string `json:"from_address"`
	ToAddress   string `json:"to_address"`
}

type reportWireResponse struct {
	ConfirmedNodesApplied  int `json:"confirmed_nodes_applied"`
	DiscoveredNodesApplied int `json:"discovered_nodes_applied"`
	HealthChecksApplied    int `json:"health_checks_applied"`
	PeerEdgesApplied       int `json:"peer_edges_applied"`
	SelfIdentityTagged     int `json:"self_identity_tagged"`
}

// batchCounts describes a prefix of each of the four queues. Remembering only
// lengths avoids retaining a second copy of the backlog during an outage.
type batchCounts struct {
	confirmed, discovered, health, edges int
}

func (s *Store) pendingCountsLocked() batchCounts {
	return batchCounts{len(s.pendingConfirmed), len(s.pendingDiscovered), len(s.pendingHealth), len(s.pendingEdges)}
}

func (b batchCounts) total() int {
	return b.confirmed + b.discovered + b.health + b.edges
}

// Preserve the original processing order so node upserts precede measurements.
func (b batchCounts) bounded(limit int) batchCounts {
	take := func(n int) int {
		n = min(n, limit)
		limit -= n
		return n
	}
	return batchCounts{take(b.confirmed), take(b.discovered), take(b.health), take(b.edges)}
}

// Preserve the prior JSON contract of [] for an empty record list.
func batchPrefix[T any](items []T, count int) []T {
	if count == 0 {
		return []T{}
	}
	return items[:count:count]
}

func discardPrefix[T any](items []T, count int) []T {
	if len(items) == count {
		return nil
	}
	clear(items[:count])
	return items[count:]
}

// flushOnce drains the records pending at entry in bounded requests. New
// arrivals stay queued for the next trigger. Self-identity is included on
// every request, even an otherwise empty periodic heartbeat.
func (s *Store) flushOnce(ctx context.Context) error {
	return s.flush(ctx, false)
}

func (s *Store) flush(ctx context.Context, closing bool) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	if closing {
		s.closed = true
	}
	remaining := s.pendingCountsLocked()
	s.flushing = remaining.total()
	s.mu.Unlock()

	if remaining.total() == 0 && len(s.cfg.SelfAddresses) == 0 {
		return nil
	}

	limit := s.flushBatchSize()
	for {
		s.mu.Lock()
		batch := remaining.bounded(limit)
		if s.retry.total() > 0 {
			// Older central servers deduplicate by raw body. Reuse the exact
			// failed prefix even when unrelated records have arrived since.
			// If forced to split again, each observation retains its own ID.
			batch = s.retry.bounded(limit)
		}
		req := reportWireRequest{
			SelfIdentity:    s.cfg.SelfAddresses,
			ConfirmedNodes:  batchPrefix(s.pendingConfirmed, batch.confirmed),
			DiscoveredNodes: batchPrefix(s.pendingDiscovered, batch.discovered),
			HealthChecks:    batchPrefix(s.pendingHealth, batch.health),
			PeerEdges:       batchPrefix(s.pendingEdges, batch.edges),
		}
		s.mu.Unlock()

		// Only this flusher can remove queue entries. Producers can append
		// concurrently without changing any value in the selected prefixes.
		resp, err := s.postReport(ctx, req)

		s.mu.Lock()
		s.recordFlushResultLocked(err)
		if err != nil {
			s.retry = batch
			s.flushing = 0
		} else {
			s.retry = batchCounts{}
			s.pendingConfirmed = discardPrefix(s.pendingConfirmed, batch.confirmed)
			s.pendingDiscovered = discardPrefix(s.pendingDiscovered, batch.discovered)
			s.pendingHealth = discardPrefix(s.pendingHealth, batch.health)
			s.pendingEdges = discardPrefix(s.pendingEdges, batch.edges)
			remaining.confirmed -= batch.confirmed
			remaining.discovered -= batch.discovered
			remaining.health -= batch.health
			remaining.edges -= batch.edges
			s.flushing = remaining.total()
		}
		s.mu.Unlock()

		if s.cfg.OnFlushResult != nil {
			s.cfg.OnFlushResult(err == nil)
		}
		if err != nil {
			return err
		}

		s.logf("remotestore: flushed report batch (collector=%s): confirmed_nodes=%d discovered_nodes=%d health_checks=%d peer_edges=%d self_identity_tagged=%d",
			s.cfg.CollectorName, resp.ConfirmedNodesApplied, resp.DiscoveredNodesApplied, resp.HealthChecksApplied, resp.PeerEdgesApplied, resp.SelfIdentityTagged)
		if remaining.total() == 0 {
			return nil
		}
	}
}

// postReport issues the actual POST /internal/collectors/report HTTP call.
func (s *Store) postReport(ctx context.Context, req reportWireRequest) (reportWireResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return reportWireResponse{}, errRemoteStore("marshal report request: %w", err)
	}

	url := strings.TrimRight(s.cfg.BaseURL, "/") + "/internal/collectors/report"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return reportWireResponse{}, errRemoteStore("build report request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Collector-Key", s.cfg.APIKey)

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return reportWireResponse{}, errRemoteStore("post report: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return reportWireResponse{}, errRemoteStore("post report: unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out reportWireResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return reportWireResponse{}, errRemoteStore("decode report response: %w", err)
	}
	return out, nil
}
