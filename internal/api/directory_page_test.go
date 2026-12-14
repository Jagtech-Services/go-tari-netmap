package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

// countingDirectoryStore simulates a large directory without materializing
// it. Record the work requested by each cold page, including empty pages.
type countingDirectoryStore struct {
	storage.Store
	total        int
	pages        []storage.DirectoryFilter
	addressBatch []int
	geoBatch     []int
}

func (*countingDirectoryStore) ListNodes(context.Context, storage.NodeFilter) ([]storage.Node, error) {
	return nil, errors.New("unexpected full directory scan")
}

func (s *countingDirectoryStore) ListDirectoryPage(_ context.Context, f storage.DirectoryFilter) ([]storage.Node, int, error) {
	s.pages = append(s.pages, f)
	nodes := make([]storage.Node, max(0, min(f.Limit, s.total-f.Offset)))
	for i := range nodes {
		binary.BigEndian.PutUint64(nodes[i].ID[:], uint64(f.Offset+i))
	}
	return nodes, s.total, nil
}

func (s *countingDirectoryStore) ListNodeAddressesForNodes(_ context.Context, ids []uuid.UUID) (map[uuid.UUID][]storage.NodeAddress, error) {
	s.addressBatch = append(s.addressBatch, len(ids))
	m := make(map[uuid.UUID][]storage.NodeAddress)
	for i, id := range ids {
		// Each pair shares an IP. Only one lookup per IP is necessary.
		m[id] = []storage.NodeAddress{{Address: fmt.Sprintf("192.0.2.%d:18189", i/2+1)}}
	}
	return m, nil
}

func (s *countingDirectoryStore) GetGeoIPCache(_ context.Context, ips []string) (map[string]storage.GeoIPEntry, error) {
	s.geoBatch = append(s.geoBatch, len(ips))
	geo := make(map[string]storage.GeoIPEntry)
	for _, ip := range ips {
		geo[ip] = storage.GeoIPEntry{City: "City", Latitude: 42}
	}
	return geo, nil
}

func TestDirectoryWorkPerMiss(t *testing.T) {
	s := &countingDirectoryStore{total: 142770}
	handler := handleDirectory(t.Context(), s, time.Minute)
	get := func(query string, status int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/directory?"+query, nil))
		if w.Code != status {
			t.Fatalf("%s: got HTTP %d, want %d", query, w.Code, status)
		}
		return w.Body.Bytes()
	}
	for _, tt := range []struct {
		offset, limit, count int
		more                 bool
	}{
		{0, 100, 100, true},
		{100, 100, 100, true},
		{70000, 500, 500, true},
		{142700, 100, 70, false},
		{142770, 100, 0, false},
		{math.MaxInt, 100, 0, false},
	} {
		query := fmt.Sprintf("limit=%d&offset=%d", tt.limit, tt.offset)
		body := get(query, http.StatusOK)
		var resp directoryResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Nodes == nil || len(resp.Nodes) != tt.count || resp.Total != s.total ||
			resp.Limit != tt.limit || resp.Offset != tt.offset || resp.HasMore != tt.more {
			t.Fatalf("%s: unexpected response metadata, nodes=%d total=%d limit=%d offset=%d more=%v",
				query, len(resp.Nodes), resp.Total, resp.Limit, resp.Offset, resp.HasMore)
		}
		if bytes.Contains(body, []byte("192.0.2.")) || bytes.Contains(body, []byte("latitude")) {
			t.Fatalf("%s: anonymous page exposed an address or coordinate", query)
		}
		for i, n := range resp.Nodes {
			if binary.BigEndian.Uint64(n.NodeID[:]) != uint64(tt.offset+i) || n.GeoCoarse == nil {
				t.Fatalf("%s: wrong page or missing coarse geo at index %d", query, i)
			}
		}
	}
	// These normalized keys should hit the pages already fetched.
	if !bytes.Equal(get("", http.StatusOK), get("limit=0", http.StatusOK)) ||
		!bytes.Equal(get("limit=999&offset=70000", http.StatusOK), get("limit=500&offset=70000", http.StatusOK)) {
		t.Fatal("normalized cache hits returned different bodies")
	}
	get("class=unknown", http.StatusBadRequest)
	get("offset=-1", http.StatusBadRequest)
	if len(s.pages) != 6 || !slices.Equal(s.addressBatch, []int{100, 100, 500, 70}) ||
		!slices.Equal(s.geoBatch, []int{50, 50, 250, 35}) {
		t.Fatalf("pages=%v address batches=%v geo batches=%v", s.pages, s.addressBatch, s.geoBatch)
	}
	// Filtering must reach the page query, including when no enrichment is needed.
	get("owner=Alice&class=attributed&offset="+strconv.Itoa(s.total), http.StatusOK)
	f := s.pages[len(s.pages)-1]
	if f.Owner != "Alice" || f.Attributed == nil || !*f.Attributed || f.Offset != s.total {
		t.Fatalf("unexpected page filter %+v", f)
	}
}
