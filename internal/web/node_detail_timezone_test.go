package web

import (
	"html"
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func TestNodeDetailIdentityTimesRenderUTC(t *testing.T) {
	// Use an explicit non-UTC location even on UTC hosts. Converting this
	// instant to UTC also crosses a date boundary.
	ts := time.Date(2026, 3, 15, 19, 30, 0, 0, time.FixedZone("PDT", -7*60*60))
	height, latency := int64(123), 25
	data := nodeDetailData{
		IdentityUpdatedAt: &ts,
		RecentSuccessfulChecks: []storage.HealthCheck{
			{PeerIdentityUpdatedAt: &ts, Height: &height, LatencyMS: &latency},
			{Height: &height, LatencyMS: &latency},
		},
	}
	tmpl, err := template.ParseFS(templatesFS, "templates/node_detail.html.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	if err := tmpl.Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	got := html.UnescapeString(body.String())
	const utc = "2026-03-16 02:30:00 +0000 UTC"
	if !strings.Contains(got, "<dd>"+utc+"</dd>") || !strings.Contains(got, "<td>"+utc+"</td>") {
		t.Fatalf("identity summary and history must both display %q", utc)
	}
	if !strings.Contains(got, "<td>—</td>") {
		t.Fatal("missing identity timestamp should retain the placeholder")
	}
}
