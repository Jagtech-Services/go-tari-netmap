package api_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/adminauth"
	"github.com/Jagtech-Services/go-tari-netmap/internal/api"
	"github.com/Jagtech-Services/go-tari-netmap/internal/collector"
	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestPollNowReturnsSurvivingIdentity(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("known public key")
	n, err := s.UpsertConfirmedNode(ctx, "192.0.2.10:18189", key, storage.DiscoverySourceRegistry)
	if err != nil {
		t.Fatal(err)
	}
	client := &fakeClient{info: map[string]collector.NodeInfo{"192.0.2.20:18189": {Reachable: true, PublicKey: key}}}
	creds := adminauth.Credentials{Username: testAdminUser, Password: testAdminPassword}
	h := api.NewRouter(ctx, s, nil, client, nil, false, creds, nil, time.Minute, time.Minute, time.Minute)
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(ctx, "POST", "/admin/nodes/poll-now", strings.NewReader("{\"host\":\"192.0.2.20\",\"port\":18189}"))
	r.SetBasicAuth(testAdminUser, testAdminPassword)
	h.ServeHTTP(w, r)
	checks, err := s.GetNodeHistory(ctx, n.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || !checks[0].Reachable {
		t.Fatal("expected probe on surviving identity")
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), n.ID.String()) {
		t.Errorf("successful poll merged identities and recorded health but endpoint returned status %d %s", w.Code, w.Body)
	}
}
