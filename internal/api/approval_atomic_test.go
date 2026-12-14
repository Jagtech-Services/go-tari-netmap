package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/adminauth"
	"github.com/Jagtech-Services/go-tari-netmap/internal/api"
	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
	"github.com/Jagtech-Services/go-tari-netmap/internal/web"
)

func registrationAPI(t *testing.T, s storage.Store, client collector.NodeClient) http.Handler {
	creds := adminauth.Credentials{Username: testAdminUser, Password: testAdminPassword}
	return api.NewRouter(t.Context(), s, nil, nil, client, client != nil, creds, nil, time.Minute, time.Minute, time.Minute)
}

func dispatchRegistration(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	if strings.HasPrefix(path, "/admin/") {
		r.SetBasicAuth(testAdminUser, testAdminPassword)
	}
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d %s", w.Code, w.Body)
	}
	return w
}

func TestWalletApprovalKeepsExactAliasForProbeAndDisplay(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("same-peer")
	primary, err := s.UpsertConfirmedNode(ctx, "192.0.2.10:18189", key, storage.DiscoverySourceRegistry)
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := s.UpsertConfirmedNode(ctx, "192.0.2.20:18189", key, storage.DiscoverySourceRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if primary.ID != alternate.ID {
		t.Fatal("expected one peer identity with two addresses")
	}
	sub, err := s.CreatePendingWalletSubmission(ctx, "192.0.2.20", 9000)
	if err != nil {
		t.Fatal(err)
	}
	// No network. The fake recognizes only the submitted and approved host.
	client := &fakeWalletHTTPClient{info: map[string]collector.NodeInfo{"192.0.2.20:9000": {Reachable: true}}}
	dispatchRegistration(t, registrationAPI(t, s, client), "POST", "/admin/wallet-submissions/"+sub.ID.String()+"/approve")
	n, err := s.GetNode(ctx, primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := collector.PollOnce(ctx, nil, nil, client, s, n); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestHealthCheck(ctx, n.ID, storage.ProbeSourceWalletHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || !latest.Reachable {
		t.Errorf("approved second host did not remain reachable when checked against same fixture, primary=%s", n.Address)
	}
	h, err := web.NewHandler(t.Context(), s, adminauth.Credentials{}, time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	w := dispatchRegistration(t, h, "GET", "/wallet-nodes")
	if !strings.Contains(w.Body.String(), "192.0.2.20:9000") {
		t.Errorf("approved second host absent from wallet list, first host listed=%t", strings.Contains(w.Body.String(), "192.0.2.10:9000"))
	}
}

// No external HTTP or wallet connections are opened. The probe callback models one
// legitimate concurrent edit completing while the HTTP handler waits for a response.
type changingWalletProbe struct {
	collector.NodeClient
	duringProbe func()
	target      string
}

func (p *changingWalletProbe) GetInfo(_ context.Context, addr string) (collector.NodeInfo, error) {
	p.target = addr
	p.duringProbe()
	height, synced := int64(1234), true
	return collector.NodeInfo{Reachable: true, Height: &height, IsSynced: &synced}, nil
}

func TestWalletApprovalRequiresUnchangedPendingSubmission(t *testing.T) {
	for _, edit := range []string{"resubmit", "reject", "same-port", "key-confirmed", "different-target"} {
		t.Run(edit, func(t *testing.T) {
			ctx := t.Context()
			store := newTestStore(t)
			const host = "203.0.113.42"
			node, err := store.UpsertDiscoveredNode(ctx, host+":18189", storage.DiscoverySourceRegistry, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			old, err := store.CreatePendingWalletSubmission(ctx, host, 9000)
			if err != nil {
				t.Fatal(err)
			}
			probe := &changingWalletProbe{duringProbe: func() {
				if edit == "reject" {
					if err := store.RejectPendingWalletSubmission(ctx, old.ID, nil); err != nil {
						t.Fatalf("reject: %v", err)
					}
					return
				}
				if edit == "key-confirmed" {
					if _, err := store.UpsertConfirmedNode(ctx, node.Address, []byte("newly-confirmed"), storage.DiscoverySourceP2P); err != nil {
						t.Fatal(err)
					}
					return
				}
				if edit == "different-target" {
					if _, err := store.UpsertConfirmedNode(ctx, host+":18222", []byte("other"), storage.DiscoverySourceP2P); err != nil {
						t.Fatal(err)
					}
					return
				}
				port := 9001
				if edit == "same-port" {
					port = 9000
				}
				if _, err := store.CreatePendingWalletSubmission(ctx, host, port); err != nil {
					t.Fatalf("resubmit: %v", err)
				}
			}}
			router := api.NewRouter(ctx, store, nil, nil, probe, true,
				adminauth.Credentials{Username: testAdminUser, Password: testAdminPassword}, nil, 0, 0, 0)
			req := httptest.NewRequest(http.MethodPost, "/admin/wallet-submissions/"+old.ID.String()+"/approve", nil)
			req.SetBasicAuth(testAdminUser, testAdminPassword)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if probe.target != host+":9000" {
				t.Fatalf("test setup: unexpected probe %q", probe.target)
			}
			after, err := store.GetPendingWalletSubmission(ctx, old.ID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.GetNode(ctx, node.ID)
			if err != nil {
				t.Fatal(err)
			}
			port := 0
			if got.WalletHTTPPort != nil {
				port = *got.WalletHTTPPort
			}
			t.Logf("HTTP %d, probed %s, submission port %d status %s, node port %d (0 = unset)",
				rec.Code, probe.target, after.WalletHTTPPort, after.Status, port)
			if rec.Code != http.StatusConflict || after.Status == storage.SubmissionStatusApproved || got.WalletHTTPPort != nil {
				t.Errorf("stale approval should conflict and leave node unmodified")
			}
		})
	}
}

// Commit a competing review after the handler has read its snapshot.
// The transaction must detect the lost race before public opt-in.
type decisionChangeStore struct {
	storage.Store
	onFinalize func()
}

func (s decisionChangeStore) FinalizeRegistration(ctx context.Context, expected storage.PendingSubmission) (storage.Node, storage.PendingSubmission, error) {
	s.onFinalize()
	return s.Store.FinalizeRegistration(ctx, expected)
}

func TestRegistrationRejectOrEditBeforeCommit(t *testing.T) {
	for _, change := range []string{"reject", "new-label", "duplicate-approval"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			s := newTestStore(t)
			const address = "198.51.100.82:18189"
			before, err := s.CreatePendingSubmission(ctx, address, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			var winning storage.Node
			conflicting := decisionChangeStore{s, func() {
				switch change {
				case "reject":
					err = s.RejectPendingSubmission(ctx, before.ID, nil)
				case "new-label":
					changed := "edited"
					_, err = s.CreatePendingSubmission(ctx, address, &changed, nil)
				case "duplicate-approval":
					winning, _, err = s.FinalizeRegistration(ctx, before)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/admin/submissions/"+before.ID.String()+"/approve", nil)
			r.SetBasicAuth(testAdminUser, testAdminPassword)
			w := httptest.NewRecorder()
			registrationAPI(t, conflicting, nil).ServeHTTP(w, r)
			if w.Code != http.StatusConflict {
				t.Fatalf("status=%d, body=%s", w.Code, w.Body)
			}
			after, err := s.GetPendingSubmission(ctx, before.ID)
			if err != nil {
				t.Fatal(err)
			}
			nodes, err := s.ListNodes(ctx, storage.NodeFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if change == "duplicate-approval" {
				if len(nodes) != 1 || nodes[0].ID != winning.ID || after.PromotedNodeID == nil || *after.PromotedNodeID != winning.ID {
					t.Fatalf("winner changed: %+v %+v", after, nodes)
				}
				return
			}
			if len(nodes) != 0 || after.Status == storage.SubmissionStatusApproved || after.PromotedNodeID != nil {
				t.Fatalf("stale approval left side effects: %+v %+v", after, nodes)
			}
		})
	}
}
