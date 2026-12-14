package storage

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A new schema in an existing database is insufficient here: extension
// installation is database-wide. Never change the supplied database.
func freshMigrationPool(t *testing.T) (*pgxpool.Pool, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(testDSN())
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		if os.Getenv("TEST_DATABASE_URL") == "" {
			t.Skipf("no integration database: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	name := "netmap_migrate_" + uuid.NewString()
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42501" {
			t.Skip("fresh migration tests require a role with CREATEDB")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Errorf("cleanup %s: %v", name, err)
		}
	})
	cfg.ConnConfig.Database = name
	cfg.MinConns, cfg.MaxConns = 0, 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var timescale bool
	err = pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM pg_available_extensions WHERE name = 'timescaledb'
	) AND current_setting('shared_preload_libraries') LIKE '%timescaledb%'`).Scan(&timescale)
	if err != nil {
		t.Fatal(err)
	}
	return pool, timescale
}

func assertMigrationState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, timescale bool) {
	t.Helper()
	rows, err := pool.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	files, err := migrationsFS.ReadDir(migrationsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".sql") {
			continue
		}
		want := !strings.Contains(file.Name(), "_optional") || timescale
		if slices.Contains(versions, file.Name()) != want {
			t.Errorf("marker for %s: want present=%t", file.Name(), want)
		}
	}
	if !timescale {
		return
	}
	var hypertables, jobs int
	err = pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM timescaledb_information.hypertables WHERE hypertable_name = 'node_health'),
		(SELECT count(*) FROM timescaledb_information.jobs WHERE hypertable_name = 'node_health'
		 AND proc_name = 'policy_retention' AND scheduled
		 AND (config->>'drop_after')::interval = interval '30 days')`).Scan(&hypertables, &jobs)
	if err != nil || hypertables != 1 || jobs != 1 {
		t.Fatalf("node_health hypertables=%d scheduled 30-day policies=%d: %v", hypertables, jobs, err)
	}
}

func TestMigrateFirstBootAndRetry(t *testing.T) {
	pool, timescale := freshMigrationPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// Check before a second run can mask an ordering failure.
	assertMigrationState(t, ctx, pool, timescale)
	if _, err := pool.Exec(ctx, `WITH n AS (
		INSERT INTO nodes(address, discovery_source) VALUES ('fixture.invalid:1', 'p2p_discovered') RETURNING id
	) INSERT INTO node_health(node_id, reachable) SELECT id, true FROM n`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	assertMigrationState(t, ctx, pool, timescale)
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM node_health").Scan(&count); err != nil || count != 1 {
		t.Fatalf("sentinel rows after retry=%d: %v", count, err)
	}
}

func TestMigrateConcurrentStartup(t *testing.T) {
	pool, timescale := freshMigrationPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	other, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	// Hold the lock until both independent migrators are waiting for it.
	blocker, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close(context.Background())
	if _, err := blocker.Exec(ctx, "SELECT pg_advisory_lock(hashtext('go-tari-netmap:migrations')::bigint)"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for _, p := range []*pgxpool.Pool{pool, other} {
		go func() { done <- migrate(ctx, p) }()
	}
	for {
		var waiting int
		err := blocker.QueryRow(ctx, `SELECT count(*) FROM pg_locks
			WHERE locktype = 'advisory' AND NOT granted
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("migration returned before lock release: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := blocker.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	assertMigrationState(t, ctx, pool, timescale)
}

func TestMigrateMarkerFailureRollsBackDDL(t *testing.T) {
	pool, timescale := freshMigrationPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// Fail *after* each script has executed, at the version insert.
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(),
		CONSTRAINT interrupt_edge CHECK (version <> '0004_peer_edge_observations.sql'),
		CONSTRAINT interrupt_extension CHECK (version <> '0002_timescale_hypertable_optional.sql')
	)`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), "interrupt_edge") {
		t.Fatalf("expected edge marker error, got %v", err)
	}
	var rolledBack bool
	if err := pool.QueryRow(ctx, `SELECT relkind = 'r' AND to_regclass('peer_edge_observations') IS NULL
		FROM pg_class WHERE oid = 'peer_edges'::regclass`).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatalf("edge script did not roll back: %v", err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE schema_migrations DROP CONSTRAINT interrupt_edge"); err != nil {
		t.Fatal(err)
	}
	if timescale {
		if err := migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), "interrupt_extension") {
			t.Fatalf("expected optional marker error, got %v", err)
		}
		if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_extension WHERE extname='timescaledb')`).Scan(&rolledBack); err != nil || !rolledBack {
			t.Fatalf("extension did not roll back: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE schema_migrations DROP CONSTRAINT interrupt_extension"); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	assertMigrationState(t, ctx, pool, timescale)
}

func TestMigrateLegacyUpgrade(t *testing.T) {
	for _, tc := range []struct{ name, missing string }{
		{"missing edge view marker", edgeViewMigration},
		{"missing health key marker", healthKeyMigration},
		{"populated database with both optional migrations pending", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, timescale := freshMigrationPool(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (
				version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
			)`); err != nil {
				t.Fatal(err)
			}
			files, err := migrationsFS.ReadDir(migrationsDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				name := file.Name()
				if name >= "0016_" || strings.Contains(name, "_optional") {
					continue
				}
				sql, err := migrationsFS.ReadFile(migrationsDir + "/" + name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, string(sql)); err != nil {
					t.Fatal(err)
				}
				if name == tc.missing {
					break // old runner lost the connection before recording the version
				}
				if _, err := pool.Exec(ctx, "INSERT INTO schema_migrations(version) VALUES ($1)", name); err != nil {
					t.Fatal(err)
				}
			}
			var viewOID uint32
			var observation uuid.UUID
			if err := pool.QueryRow(ctx, `WITH n AS (
				INSERT INTO nodes(address, discovery_source) VALUES ('fixture.invalid:1', 'p2p_discovered') RETURNING id
			) INSERT INTO peer_edge_observations(from_node_id, to_node_id)
				SELECT id, id FROM n RETURNING 'peer_edges'::regclass::oid, id`).Scan(&viewOID, &observation); err != nil {
				t.Fatal(err)
			}
			var health uuid.UUID
			if err := pool.QueryRow(ctx, `INSERT INTO node_health(node_id, reachable)
				SELECT id, true FROM nodes RETURNING id`).Scan(&health); err != nil {
				t.Fatal(err)
			}
			if err := migrate(ctx, pool); err != nil {
				t.Fatal(err)
			}
			assertMigrationState(t, ctx, pool, timescale)
			var preserved bool
			if err := pool.QueryRow(ctx, "SELECT 'peer_edges'::regclass::oid = $1 AND id = $2 FROM peer_edges",
				viewOID, observation).Scan(&preserved); err != nil || !preserved {
				t.Fatalf("lost view or observation during recovery: %v", err)
			}
			if err := pool.QueryRow(ctx, "SELECT id = $1 AND reachable FROM node_health", health).Scan(&preserved); err != nil || !preserved {
				t.Fatalf("lost health check during upgrade: %v", err)
			}
		})
	}
}

func TestMigrateRefusesUnrecognizedView(t *testing.T) {
	pool, _ := freshMigrationPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, "CREATE VIEW peer_edges AS SELECT 42 AS id"); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), edgeViewMigration) {
		t.Fatalf("expected a conflicting view error, got %v", err)
	}
	var intact bool
	if err := pool.QueryRow(ctx, `SELECT id = 42 AND NOT EXISTS (
		SELECT FROM schema_migrations WHERE version = $1
	) FROM peer_edges`, edgeViewMigration).Scan(&intact); err != nil || !intact {
		t.Fatalf("conflicting view changed or was marked as migrated: %v", err)
	}
}
