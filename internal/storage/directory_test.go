package storage

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDirectoryFilteredPagination(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	for i, tags := range []map[string]any{
		nil, {"owner": "Alice"}, {"owner": true}, {"owner": "Bob"},
		{"owner": ""}, {"owner": "Alice"}, {"owner": nil}, {"owner": " "},
		{"owner": 42}, {"pool_owned": true}, {"owner": "true"}, {"owner": []string{"Bob"}},
	} {
		if _, err := store.UpsertDiscoveredNode(ctx, fmt.Sprintf("n%02d:1", i), DiscoverySourceP2P, tags, nil); err != nil {
			t.Fatal(err)
		}
	}

	attributed, anonymous := true, false
	for _, tt := range []struct {
		name   string
		filter DirectoryFilter
		total  int
		page   []string
	}{
		{"anonymous", DirectoryFilter{Attributed: &anonymous, Limit: 10}, 7,
			[]string{"n00:1", "n02:1", "n04:1", "n06:1", "n08:1", "n09:1", "n11:1"}},
		{"attributed", DirectoryFilter{Attributed: &attributed, Limit: 2, Offset: 2}, 5, []string{"n05:1", "n07:1"}},
		{"owner and class", DirectoryFilter{Owner: "Alice", Attributed: &attributed, Limit: 2, Offset: 1}, 2, []string{"n05:1"}},
		{"owner excludes boolean", DirectoryFilter{Owner: "true", Limit: 2}, 1, []string{"n10:1"}},
		{"case sensitive", DirectoryFilter{Owner: "alice", Limit: 2}, 0, nil},
		{"NUL", DirectoryFilter{Owner: "Alice\x00", Limit: 2}, 0, nil},
		{"invalid UTF-8", DirectoryFilter{Owner: "\xff", Limit: 2}, 0, nil},
		{"incompatible", DirectoryFilter{Owner: "Alice", Attributed: &anonymous, Limit: 2}, 0, nil},
		{"exact end", DirectoryFilter{Owner: "Alice", Limit: 2, Offset: 2}, 2, nil},
		{"huge offset", DirectoryFilter{Limit: 500, Offset: math.MaxInt}, 12, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes, total, err := store.ListDirectoryPage(ctx, tt.filter)
			if err != nil {
				t.Fatal(err)
			}
			var page []string
			for _, n := range nodes {
				page = append(page, n.Address)
			}
			if total != tt.total || !slices.Equal(page, tt.page) {
				t.Errorf("got total %d page %v, want total %d page %v", total, page, tt.total, tt.page)
			}
		})
	}
}

func TestDirectoryAddressTies(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	// Confirmed identities may all lack a primary address. Their page
	// boundaries must follow ID order even when inserted out of order.
	var ids []string
	for i := 1; i <= 8; i++ {
		n, err := store.UpsertConfirmedNodeByPubKey(ctx, []byte{byte(i)}, DiscoverySourceP2P)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, n.ID.String())
	}
	slices.Sort(ids)
	for i, want := range ids {
		nodes, total, err := store.ListDirectoryPage(ctx, DirectoryFilter{Limit: 1, Offset: i})
		if err != nil || total != len(ids) || len(nodes) != 1 || nodes[0].ID.String() != want {
			t.Fatalf("offset %d: got total %d page %+v err %v, want ID %s", i, total, nodes, err, want)
		}
	}
}

// Interleave an independent commit between the reader's count and page
// queries, without timing assumptions or sleeps.
type directoryTracer struct {
	queries int
	insert  func()
}

func (tr *directoryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM nodes") {
		tr.queries++
		if tr.queries == 2 {
			tr.insert()
		}
	}
	return ctx
}

func (*directoryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestDirectoryPageSnapshot(t *testing.T) {
	writer := newTestStore(t)
	ctx := t.Context()
	insert := func(address string) {
		if _, err := writer.UpsertDiscoveredNode(ctx, address, DiscoverySourceP2P, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	insert("z:1")
	cfg, err := pgxpool.ParseConfig(testDSN())
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Tracer = &directoryTracer{insert: func() { insert("a:1") }}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reader := &pgStore{pool: pool}
	filter := DirectoryFilter{Limit: 2}
	nodes, total, err := reader.ListDirectoryPage(ctx, filter)
	if err != nil || total != 1 || len(nodes) != 1 || nodes[0].Address != "z:1" {
		t.Fatalf("first snapshot: total %d page %+v err %v", total, nodes, err)
	}
	nodes, total, err = reader.ListDirectoryPage(ctx, filter)
	if err != nil || total != 2 || len(nodes) != 2 || nodes[0].Address != "a:1" {
		t.Fatalf("next snapshot: total %d page %+v err %v", total, nodes, err)
	}
}
