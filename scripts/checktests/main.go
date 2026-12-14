// Command checktests verifies that CI runs against the requested database
// and accounts for every top-level test listed by the Go tool.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	module     = "github.com/Jagtech-Services/go-tari-netmap/"
	storagePkg = module + "internal/storage"
	postgres   = "postgres"
	timescale  = "timescale"
)

type testID struct {
	Package string
	Test    string
}

var hypertable = testID{storagePkg, "TestNodeHealthHypertableCompatiblePK"}

// The dynamic inventory grows with the suite. These checks also catch a
// narrowed list command that silently omits a database-backed package.
var required = []testID{
	{storagePkg, "TestMigrateFirstBootAndRetry"},
	hypertable,
	{module + "internal/web", "TestNodeDetailIdentityUpdatedAt"},
	{module + "internal/api", "TestNodesMapEndpoint"},
	{module + "internal/collector", "TestPollRecordsHealthChecksAndRespectsCadence"},
	{module + "internal/remotestore", "TestEndToEndReportFlowAgainstRealCentralAPI"},
	{module + "cmd/netmap", "TestRefreshPopulatesGauges"},
	{module + "cmd/netmap-p2p-responder", "TestOnPeerIdentityRecordsConfirmedNodeAndHealthCheck"},
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "checktests:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 || (args[0] != postgres && args[0] != timescale) {
		return errors.New("usage: checktests postgres|timescale preflight|migrations|suite [inventory.json]")
	}
	profile, stage := args[0], args[1]
	if stage == "preflight" {
		return preflight(profile, os.Getenv("TEST_DATABASE_URL"))
	}
	if len(args) != 3 || (stage != "migrations" && stage != "suite") {
		return errors.New("expected migrations or suite and the go test -list JSON file")
	}
	inventory, err := os.Open(args[2])
	if err != nil {
		return err
	}
	defer inventory.Close()
	return verify(profile, stage, inventory, os.Stdin, os.Stdout)
}

func preflight(profile, dsn string) error {
	if dsn == "" {
		return errors.New("TEST_DATABASE_URL must point to a disposable test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		// Avoid printing the connection string in the build log.
		return errors.New("cannot connect to TEST_DATABASE_URL")
	}
	defer db.Close(ctx)
	var major int
	var createdb, installed, preloaded bool
	err = db.QueryRow(ctx, `
		SELECT current_setting('server_version_num')::int / 10000,
		       rolcreatedb OR rolsuper,
		       EXISTS (SELECT FROM pg_available_extensions WHERE name = 'timescaledb'),
		       current_setting('shared_preload_libraries') LIKE '%timescaledb%'
		FROM pg_roles WHERE rolname = current_user`).Scan(&major, &createdb, &installed, &preloaded)
	if err != nil {
		return fmt.Errorf("inspect test database: %w", err)
	}
	wantTS := profile == timescale
	if major != 16 || !createdb || installed != wantTS || preloaded != wantTS {
		return fmt.Errorf("unexpected %s test database: PostgreSQL %d, CREATEDB=%t, TimescaleDB available=%t preloaded=%t",
			profile, major, createdb, installed, preloaded)
	}
	return nil
}

type event struct {
	testID
	Action string
	Output string
}

func events(r io.Reader, visit func(event) error) error {
	decoder := json.NewDecoder(r)
	var firstErr error
	for {
		var e event
		if err := decoder.Decode(&e); err != nil {
			if errors.Is(err, io.EOF) {
				return firstErr
			}
			return fmt.Errorf("decode go test -json: %w", err)
		}
		// Drain the stream after a failure, so the producer can finish
		// test cleanup and emit diagnostics without a broken pipe.
		if err := visit(e); err != nil && firstErr == nil {
			firstErr = err
		}
	}
}

func verify(profile, stage string, list, results io.Reader, log io.Writer) error {
	expected := make(map[testID]bool)
	if err := events(list, func(e event) error {
		name := strings.TrimSpace(e.Output)
		if e.Action == "output" && e.Test == "" && strings.HasPrefix(name, "Test") {
			expected[testID{e.Package, name}] = true
		}
		return nil
	}); err != nil {
		return err
	}
	for _, id := range required {
		if !expected[id] {
			return fmt.Errorf("test inventory missing %s.%s", id.Package, id.Test)
		}
	}
	if stage == "migrations" {
		for id := range expected {
			if id.Package != storagePkg || !strings.HasPrefix(id.Test, "TestMigrate") {
				delete(expected, id)
			}
		}
	}

	var passed, skipped int
	var missingExtension bool
	err := events(results, func(e event) error {
		if e.Output != "" {
			fmt.Fprint(log, e.Output)
		}
		if e.testID == hypertable && strings.Contains(e.Output, "skipping: timescaledb extension unavailable:") &&
			strings.Contains(e.Output, "SQLSTATE 0A000") {
			missingExtension = true
		}
		if e.Action == "fail" || e.Action == "build-fail" {
			return fmt.Errorf("failed %s %s", e.Package, e.Test)
		}
		if e.Test == "" || (e.Action != "pass" && e.Action != "skip") {
			return nil // Includes package-only skips for packages with no tests.
		}
		if e.Action == "skip" && !(profile == postgres && e.testID == hypertable && missingExtension) {
			return fmt.Errorf("unexpected skip: %s.%s", e.Package, e.Test)
		}
		if strings.Contains(e.Test, "/") || !strings.HasPrefix(e.Test, "Test") {
			return nil // The inventory contains top-level tests only.
		}
		if !expected[e.testID] {
			return fmt.Errorf("unexpected or duplicate test: %s.%s", e.Package, e.Test)
		}
		delete(expected, e.testID)
		if e.Action == "skip" {
			skipped++
		} else {
			passed++
		}
		return nil
	})
	if err != nil {
		return err
	}
	for id := range expected {
		return fmt.Errorf("%d missing results, including %s.%s", len(expected), id.Package, id.Test)
	}
	fmt.Fprintf(log, "%s %s: %d passed, %d skipped\n", profile, stage, passed, skipped)
	return nil
}
