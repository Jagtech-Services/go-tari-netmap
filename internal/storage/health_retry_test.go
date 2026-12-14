package storage

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestLocalHealthInsertRetriesOnlyRolledBackStatements(t *testing.T) {
	s := newTestStore(t).(*pgStore)
	ctx := t.Context()
	n, err := s.UpsertDiscoveredNode(ctx, "retry.invalid:1", DiscoverySourceP2P, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Abort a real insert after writing its row. A sequence counts attempts
	// across rollbacks, including a rollback of the first TimescaleDB chunk.
	// Restrict the trigger to this fixture and remove it with its function.
	schema := fmt.Sprintf("test_health_%x", n.ID[:])
	if _, err := s.pool.Exec(ctx, fmt.Sprintf(`
		CREATE SCHEMA %[1]s;
		CREATE SEQUENCE %[1]s.attempt;
		CREATE FUNCTION %[1]s.fail_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('%[1]s.attempt') <= NEW.height THEN
				RAISE EXCEPTION USING ERRCODE = NEW.version, MESSAGE = 'health retry fixture';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %[1]s AFTER INSERT ON node_health FOR EACH ROW
			WHEN (NEW.node_id = '%[2]s'::uuid) EXECUTE FUNCTION %[1]s.fail_insert()
	`, schema, n.ID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.pool.Exec(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})

	for _, tc := range []struct {
		code     string
		failures int64
		attempts int64
		rows     int
	}{
		{"40P01", 1, 2, 1},
		{"40001", 2, 3, 1},
		{"40P01", 3, 3, 0},
		{"40001", 4, 3, 0},
		{"23503", 1, 1, 0},
		{"23505", 1, 1, 0},
		{"08006", 1, 1, 0},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.code, tc.failures), func(t *testing.T) {
			if _, err := s.pool.Exec(ctx, "ALTER SEQUENCE "+schema+".attempt RESTART"); err != nil {
				t.Fatal(err)
			}
			err := s.RecordHealthCheck(ctx, HealthCheckInput{
				NodeID: n.ID, ProbeSource: ProbeSourceP2P, Reachable: true,
				Height: &tc.failures, Version: &tc.code,
			})
			var pg *pgconn.PgError
			if tc.rows == 1 && err != nil {
				t.Fatal(err)
			}
			if tc.rows == 0 && (!errors.As(err, &pg) || pg.Code != tc.code) {
				t.Fatalf("expected SQLSTATE %s, got %v", tc.code, err)
			}
			var attempts int64
			if err := s.pool.QueryRow(ctx, "SELECT last_value FROM "+schema+".attempt").Scan(&attempts); err != nil {
				t.Fatal(err)
			}
			var rows int
			if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM node_health WHERE node_id=$1 AND version=$2 AND height=$3", n.ID, tc.code, tc.failures).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if attempts != tc.attempts || rows != tc.rows {
				t.Fatalf("attempts=%d rows=%d, want attempts=%d rows=%d", attempts, rows, tc.attempts, tc.rows)
			}
		})
	}
}
