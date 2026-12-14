package web_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Jagtech-Services/go-tari-netmap/internal/adminauth"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
	"github.com/Jagtech-Services/go-tari-netmap/internal/web"
)

// Track the bounded reads that remain after the shared header is warm.
type dashboardBatchStore struct {
	*countingWebStore
	pages, totals, topPeered int
	addresses, identities    []int
	history                  [][2]int
}

func (s *dashboardBatchStore) ListNodes(ctx context.Context, f storage.NodeFilter) ([]storage.Node, error) {
	s.pages++
	return s.countingWebStore.ListNodes(ctx, f)
}

func (s *dashboardBatchStore) CountNodes(ctx context.Context, f storage.NodeFilter) (int, error) {
	if f.ReachableSince != nil && f.Confirmed == nil {
		s.totals++
	}
	return s.Store.CountNodes(ctx, f)
}

func (s *dashboardBatchStore) TopPeeredNodes(ctx context.Context, since time.Time, limit int) ([]storage.NodeDegree, error) {
	s.topPeered++
	return s.Store.TopPeeredNodes(ctx, since, limit)
}

func (s *dashboardBatchStore) GetNodes(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]storage.Node, error) {
	s.identities = append(s.identities, len(ids))
	return s.Store.GetNodes(ctx, ids)
}

func (s *dashboardBatchStore) ListNodeAddressesForNodes(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]storage.NodeAddress, error) {
	s.addresses = append(s.addresses, len(ids))
	return s.Store.ListNodeAddressesForNodes(ctx, ids)
}

func (s *dashboardBatchStore) GetNodeHistoryForNodes(ctx context.Context, ids []uuid.UUID, limit int) (map[uuid.UUID][]storage.HealthCheck, error) {
	s.history = append(s.history, [2]int{len(ids), limit})
	return s.Store.GetNodeHistoryForNodes(ctx, ids, limit)
}

func (*dashboardBatchStore) GetNode(context.Context, uuid.UUID) (storage.Node, error) {
	return storage.Node{}, errors.New("unexpected per-row identity read")
}

func (*dashboardBatchStore) ListNodeAddresses(context.Context, uuid.UUID) ([]storage.NodeAddress, error) {
	return nil, errors.New("unexpected per-row address read")
}

func (*dashboardBatchStore) GetNodeHistory(context.Context, uuid.UUID, int) ([]storage.HealthCheck, error) {
	return nil, errors.New("unexpected per-row history read")
}

func TestDashboardWarmPageBatches(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	var hub uuid.UUID
	for i := range 55 {
		n, err := store.UpsertDiscoveredNode(ctx, fmt.Sprintf("n%02d:1", i), storage.DiscoverySourceP2P, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordHealthCheck(ctx, storage.HealthCheckInput{
			NodeID: n.ID, ProbeSource: storage.ProbeSourceGRPC, Reachable: true,
		}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			hub = n.ID
		} else if i < 10 {
			if err := store.RecordPeerEdgeObservation(ctx, hub, n.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	s := &dashboardBatchStore{countingWebStore: &countingWebStore{Store: store}}
	handler, err := web.NewHandler(ctx, s, adminauth.Credentials{}, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d: %s", path, w.Code, w.Body)
		}
	}
	get("/network?page=100") // Populate the shared header cache.
	s.pages = 0
	get("/")
	get("/?page=2")
	get("/network?limit=200")
	if s.capabilityCalls.Load() != 1 || s.networkHeightCalls.Load() != 1 ||
		s.pages != 3 || s.totals != 2 || s.topPeered != 2 {
		t.Fatalf("summary=%d height=%d pages=%d totals=%d top=%d", s.capabilityCalls.Load(),
			s.networkHeightCalls.Load(), s.pages, s.totals, s.topPeered)
	}
	if !slices.Equal(s.identities, []int{10, 10}) ||
		!slices.Equal(s.addresses, []int{50, 10, 5, 10, 55}) ||
		!slices.Equal(s.history, [][2]int{{50, 1}, {5, 1}, {55, 3}}) {
		t.Fatalf("batch sizes identities=%v addresses=%v history=%v", s.identities, s.addresses, s.history)
	}
}
