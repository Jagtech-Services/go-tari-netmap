package storage

import (
	"context"
	"embed"
	"fmt"
	"log"
	"path"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// migrationsFS embeds the numbered .sql migration files applied at
// startup. Files whose name contains "_optional" are allowed to fail (see
// 0002_timescale_hypertable_optional.sql for why) — the runner logs the
// failure and continues instead of aborting the whole migration run.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	migrationsDir       = "migrations"
	hypertableMigration = "0002_timescale_hypertable_optional.sql"
	edgeViewMigration   = "0004_peer_edge_observations.sql"
	healthKeyMigration  = "0005_node_health_hypertable_pk_fix.sql"
)

// VerifyHealthRetention checks the table resolved by the application's
// search path. Restored migration markers can outlive the actual policy.
// Never create, reschedule or change a job as a side effect of this check.
func (s *pgStore) VerifyHealthRetention(ctx context.Context) error {
	var ok bool
	err := s.pool.QueryRow(ctx, `
		SELECT coalesce(count(*) = 1 AND bool_and(
		    j.scheduled AND (j.config->>'drop_after')::interval = interval '30 days'
		), false)
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN timescaledb_information.hypertables h
		  ON h.hypertable_schema = n.nspname AND h.hypertable_name = c.relname
		JOIN timescaledb_information.jobs j
		  ON j.hypertable_schema = h.hypertable_schema AND j.hypertable_name = h.hypertable_name
		WHERE c.oid = to_regclass('node_health') AND j.proc_name = 'policy_retention'
	`).Scan(&ok)
	if err != nil {
		return fmt.Errorf("storage: inspect TimescaleDB node_health retention: %w", err)
	}
	if !ok {
		return fmt.Errorf("storage: expected a node_health hypertable with one scheduled 30-day retention policy")
	}
	return nil
}

// Serialize the whole run, including creation of the version table, on one
// session. Commit each file separately so locks on a busy table do not last
// through unrelated migrations. Nothing here needs a second pool slot.
func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("storage: acquire migration connection: %w", err)
	}
	// Always retire the migration session. This releases the advisory lock
	// even on cancellation and ensures that a rolled-back CREATE EXTENSION
	// cannot leave TimescaleDB's loader in the session used for a retry.
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Hijack().Close(closeCtx)
	}()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('go-tari-netmap:migrations')::bigint)`); err != nil {
		return fmt.Errorf("storage: lock migrations: %w", err)
	}
	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    text PRIMARY KEY,
			applied_at timestamptz NOT NULL DEFAULT now()
		)
	`); err != nil {
		return fmt.Errorf("storage: create schema_migrations: %w", err)
	}

	entries, err := migrationsFS.ReadDir(migrationsDir)
	if err != nil {
		return fmt.Errorf("storage: read migrations dir: %w", err)
	}

	// ReadDir returns filename order. The original 0002 requires the
	// partition-compatible UNIQUE(id, ts) introduced by 0005. Defer it
	// until that prerequisite is committed, keeping existing ledger keys.
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") || e.Name() == hypertableMigration {
			continue
		}
		names = append(names, e.Name())
		if e.Name() == healthKeyMigration {
			names = append(names, hypertableMigration)
		}
	}

	for _, name := range names {
		var applied bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, name,
		).Scan(&applied); err != nil {
			return fmt.Errorf("storage: check migration %s: %w", name, err)
		}
		if applied {
			continue
		}

		if err := applyMigration(ctx, conn, name); err != nil {
			return fmt.Errorf("storage: migration %s: %w", name, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, conn *pgxpool.Conn, name string) error {
	contents, err := migrationsFS.ReadFile(path.Join(migrationsDir, name))
	if err != nil {
		return fmt.Errorf("read SQL: %w", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) // no-op after commit

	recovered, err := legacyMigrationCommitted(ctx, tx, name)
	if err != nil {
		return fmt.Errorf("check previous DDL: %w", err)
	}
	if !recovered {
		if _, err := tx.Exec(ctx, string(contents)); err != nil {
			// Only a failure of optional SQL is recoverable. A failed
			// rollback, marker write, or commit must surface to the caller.
			if !strings.Contains(name, "_optional") || ctx.Err() != nil {
				return fmt.Errorf("apply SQL: %w", err)
			}
			if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
				return fmt.Errorf("rollback after %v: %w", err, rollbackErr)
			}
			log.Printf("storage: optional migration %s failed, skipping (will retry next startup): %v", name, err)
			return nil
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name)
	if err != nil {
		return fmt.Errorf("record version: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("record version: expected one row, got %d", tag.RowsAffected())
	}
	return tx.Commit(ctx)
}

// The old runner could commit DDL and lose its marker. These two files
// cannot be replayed verbatim in that state. Recognize only the expected
// postconditions. Other shapes still go through the original SQL, which
// fails on conflicting views or constraints instead of marking them applied.
func legacyMigrationCommitted(ctx context.Context, tx pgx.Tx, name string) (bool, error) {
	var query string
	switch name {
	case edgeViewMigration:
		query = `SELECT EXISTS (
			SELECT 1 FROM pg_class v
			JOIN pg_rewrite r ON r.ev_class = v.oid AND r.rulename = '_RETURN'
			JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
			WHERE v.oid = to_regclass('peer_edges') AND v.relkind = 'v'
			  AND d.refclassid = 'pg_class'::regclass
			  AND d.refobjid = to_regclass('peer_edge_observations')
			  AND to_regclass('idx_peer_edge_observations_from_to_observed_at') IS NOT NULL
			  AND to_regclass('idx_peer_edge_observations_observed_at') IS NOT NULL
			  AND (SELECT array_agg(a.attname::text ORDER BY a.attnum)
			       FROM pg_attribute a WHERE a.attrelid = v.oid AND a.attnum > 0 AND NOT a.attisdropped)
			      = ARRAY['id', 'from_node_id', 'to_node_id', 'first_seen', 'last_seen']
		)`
	case healthKeyMigration:
		query = `SELECT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conrelid = to_regclass('node_health')
			  AND conname = 'node_health_id_ts_key' AND contype = 'u'
			  AND pg_get_constraintdef(oid) = 'UNIQUE (id, ts)'
		) AND NOT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conrelid = to_regclass('node_health') AND conname = 'node_health_pkey'
		)`
	default:
		return false, nil
	}
	var committed bool
	err := tx.QueryRow(ctx, query).Scan(&committed)
	return committed, err
}
