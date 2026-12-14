package storage

import (
	"os"
	"strings"
	"testing"
)

func TestIdentityMixedCaseSecondaryAddress(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	key := []byte("confirmed")
	known, err := s.UpsertConfirmedNode(ctx, "primary.invalid:1", key, DiscoverySourceRegistry)
	if err != nil {
		t.Fatal(err)
	}
	const original = "Mixed.Example:18189"
	if _, err = s.UpsertConfirmedNode(ctx, original, key, DiscoverySourceP2P); err != nil {
		t.Fatal(err)
	}
	// Look up the secondary spelling before another write could add it.
	alias := strings.ToLower(original)
	if ok, err := s.IsAddressPubliclyOptedIn(ctx, alias); err != nil || !ok {
		t.Fatalf("alias registration missing: %t %v", ok, err)
	}
	n, err := s.UpsertDiscoveredNode(ctx, alias, DiscoverySourceP2P, nil, nil)
	if err != nil || n.ID != known.ID {
		t.Fatalf("new placeholder for known alias: %v %v", n.ID, err)
	}
	addresses, err := s.ListNodeAddresses(ctx, n.ID)
	if err != nil || len(addresses) != 2 || (addresses[0].Address != original && addresses[1].Address != original) {
		t.Fatalf("expected two addresses with original spelling, got %+v %v", addresses, err)
	}
}

func TestMigratePrebuiltAddressIndexes(t *testing.T) {
	pool, _ := freshMigrationPool(t)
	ctx := t.Context()
	if err := migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	const marker = "0019_address_lookups.sql"
	exec := func(query string) {
		t.Helper()
		if _, err := pool.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	// Model an existing deployment and an index name claimed by an
	// incompatible definition. No broken prebuild may acquire a marker.
	if _, err := pool.Exec(ctx, "DELETE FROM schema_migrations WHERE version=$1", marker); err != nil {
		t.Fatal(err)
	}
	exec("DROP INDEX idx_nodes_address_folded, idx_nodes_address_id, idx_node_addresses_address_folded")
	exec("CREATE INDEX idx_nodes_address_folded ON nodes(first_seen)")
	if err := migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), "address index") {
		t.Fatalf("incompatible prebuild: %v", err)
	}
	var recorded bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM schema_migrations WHERE version=$1)", marker).Scan(&recorded); err != nil || recorded {
		t.Fatalf("wrong marker after failed prebuild: recorded=%t err=%v", recorded, err)
	}
	exec("DROP INDEX idx_nodes_address_folded")
	ddl, err := os.ReadFile("../../scripts/prebuild_address_indexes.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(ddl), "\n") {
		if strings.HasPrefix(line, "CREATE INDEX CONCURRENTLY") {
			exec(line)
		}
	}
	indexes := func() string {
		t.Helper()
		var ids string
		if err := pool.QueryRow(ctx, `SELECT concat_ws(',', 'idx_nodes_address_folded'::regclass::oid,
			'idx_nodes_address_id'::regclass::oid, 'idx_node_addresses_address_folded'::regclass::oid)`).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	before := indexes()
	if err := migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if indexes() != before {
		t.Fatal("prebuilt indexes were replaced")
	}
}
