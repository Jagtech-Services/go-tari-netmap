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
)

type approvalProbe struct {
	collector.NodeClient
	started chan string
	stopped chan string
}

func (p *approvalProbe) GetInfo(ctx context.Context, addr string) (collector.NodeInfo, error) {
	p.started <- addr
	<-ctx.Done()
	p.stopped <- addr
	return collector.NodeInfo{}, ctx.Err()
}

func TestApprovalProbeHasCapacityAndJoinsAtShutdown(t *testing.T) {
	store := newTestStore(t)
	pending, err := store.CreatePendingSubmission(t.Context(), "203.0.113.9:18189", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &approvalProbe{started: make(chan string, 3), stopped: make(chan string, 3)}
	creds := adminauth.Credentials{Username: testAdminUser, Password: testAdminPassword}
	ctx, stop := api.WithBackgroundWorkers(t.Context())
	workers, backlog := api.AsyncProbePoolWorkers, api.AsyncProbePoolBacklog
	api.AsyncProbePoolWorkers, api.AsyncProbePoolBacklog = 1, 1
	h := api.NewRouter(ctx, store, nil, p, nil, false, creds, nil, time.Minute, time.Minute, time.Minute)
	api.AsyncProbePoolWorkers, api.AsyncProbePoolBacklog = workers, backlog
	post := func(path, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.SetBasicAuth(testAdminUser, testAdminPassword)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("POST %s: %d %s", path, w.Code, w.Body)
		}
	}
	waitForProbe := func(want string) {
		t.Helper()
		select {
		case got := <-p.started:
			if got != want {
				t.Fatalf("started %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("probe of %s never started", want)
		}
	}
	post("/nodes", `{"host":"203.0.113.1","port":18189}`, http.StatusAccepted)
	waitForProbe("203.0.113.1:18189")
	post("/nodes", `{"host":"203.0.113.2","port":18189}`, http.StatusAccepted)
	post("/admin/submissions/"+pending.ID.String()+"/approve", "", http.StatusOK)
	waitForProbe(pending.Address)
	joined := make(chan struct{})
	go func() { stop(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("router workers did not shut down")
	}
	if len(p.stopped) != 2 || len(p.started) != 0 {
		t.Fatalf("stopped %d probes, started %d unexpected probes", len(p.stopped), len(p.started))
	}
}
