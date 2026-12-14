package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestPreflightRequiresExplicitDatabase(t *testing.T) {
	if err := preflight(postgres, ""); err == nil {
		t.Fatal("an absent TEST_DATABASE_URL must fail before running integration tests")
	}
}

func TestVerifyTestInventory(t *testing.T) {
	const unavailable = "skipping: timescaledb extension unavailable: extension is not available (SQLSTATE 0A000)"
	ordinary := testID{storagePkg, "TestExtra"}
	migration := testID{storagePkg, "TestMigrateConcurrentStartup"}
	tests := append([]testID{ordinary, migration}, required...)
	encode := func(events []event) io.Reader {
		var b bytes.Buffer
		for _, e := range events {
			if err := json.NewEncoder(&b).Encode(e); err != nil {
				t.Fatal(err)
			}
		}
		return &b
	}
	for _, tt := range []struct {
		name, profile, stage string
		skip                 testID
		reason               string
		omit                 testID
		extra                event
		wantError            string
	}{
		{name: "plain PG", profile: postgres, stage: "suite", skip: hypertable, reason: unavailable},
		{name: "Timescale", profile: timescale, stage: "suite"},
		{name: "migrations first", profile: postgres, stage: "migrations"},
		{name: "missing CREATEDB", profile: postgres, stage: "migrations", skip: migration, wantError: "unexpected skip"},
		{name: "absent Timescale", profile: timescale, stage: "suite", skip: hypertable, reason: unavailable, wantError: "unexpected skip"},
		{name: "wrong skip reason", profile: postgres, stage: "suite", skip: hypertable, reason: "cannot reach test database", wantError: "unexpected skip"},
		{name: "other test skipped", profile: postgres, stage: "suite", skip: ordinary, reason: unavailable, wantError: "unexpected skip"},
		{name: "missing test", profile: postgres, stage: "suite", omit: ordinary, wantError: "missing results"},
		{name: "missing package", profile: postgres, stage: "suite",
			omit: testID{module + "internal/web", "TestNodeDetailIdentityUpdatedAt"}, wantError: "missing results"},
		{name: "missing migration", profile: timescale, stage: "migrations", omit: migration, wantError: "missing results"},
		{name: "package with no tests", profile: postgres, stage: "suite", extra: event{testID: testID{Package: "empty"}, Action: "skip"}},
		{name: "subtest skipped", profile: postgres, stage: "suite",
			extra: event{testID: testID{storagePkg, "TestExtra/child"}, Action: "skip"}, wantError: "unexpected skip"},
		{name: "duplicate", profile: postgres, stage: "suite",
			extra: event{testID: ordinary, Action: "pass"}, wantError: "duplicate"},
		{name: "failed package", profile: postgres, stage: "suite",
			extra: event{testID: testID{Package: storagePkg}, Action: "fail"}, wantError: "failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var list, results []event
			for _, id := range tests {
				list = append(list, event{testID: testID{Package: id.Package}, Action: "output", Output: id.Test + "\n"})
				if id == tt.omit || (tt.stage == "migrations" && !strings.HasPrefix(id.Test, "TestMigrate")) {
					continue
				}
				if id == tt.skip {
					results = append(results, event{testID: id, Action: "output", Output: tt.reason}, event{testID: id, Action: "skip"})
				} else {
					results = append(results, event{testID: id, Action: "pass"})
				}
			}
			if tt.extra.Action != "" {
				results = append(results, tt.extra)
			}
			err := verify(tt.profile, tt.stage, encode(list), encode(results), io.Discard)
			if (err == nil) != (tt.wantError == "") || err != nil && !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("verify = %v, want error containing %q", err, tt.wantError)
			}
		})
	}
}

func TestVerifyRejectsEmptyOrBrokenInventory(t *testing.T) {
	for _, list := range []string{"", "{", `{"Action":"output","Output":"TestUnrelated"}`} {
		if err := verify(postgres, "suite", strings.NewReader(list), strings.NewReader(""), io.Discard); err == nil {
			t.Errorf("accepted invalid inventory %q", list)
		}
	}
}
