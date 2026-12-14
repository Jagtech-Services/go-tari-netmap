package storage

import "testing"

func TestMigrateVerifyHealthRetention(t *testing.T) {
	pool, timescale := freshMigrationPool(t)
	s := &pgStore{pool: pool}
	ctx := t.Context()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		err := s.VerifyHealthRetention(ctx)
		if (err == nil) != want {
			t.Fatalf("retention check error = %v, want success %t", err, want)
		}
	}
	check(timescale)
	if !timescale {
		return
	}
	// The ledger is complete in each case. Migration alone cannot
	// distinguish these restored states from a healthy installation.
	for _, stmt := range []string{
		`SELECT alter_job(job_id, scheduled => false) FROM timescaledb_information.jobs
		 WHERE hypertable_name='node_health' AND proc_name='policy_retention'`,
		`SELECT remove_retention_policy('node_health')`,
		`SELECT add_retention_policy('node_health', interval '90 days')`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		check(false)
	}
}
