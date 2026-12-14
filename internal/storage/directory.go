package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// DirectoryFilter selects a page of the public directory. Attributed selects
// nodes with (true) or without (false) a nonempty string owner tag. A nil
// pointer includes both classes. Owner, if nonempty, is an exact match.
// Unlike NodeFilter.Owned, neither criterion depends on pool_owned.
type DirectoryFilter struct {
	Owner      string
	Attributed *bool
	Limit      int
	Offset     int
}

// Mirror collector.HasOwnerTag. PostgreSQL returns NULL for a missing key
// and ->> alone would also turn numbers and booleans into matching text.
const nodeHasOwnerPredicate = `COALESCE(jsonb_typeof(tags->'owner') = 'string' AND tags->>'owner' <> '', false)`

// ListDirectoryPage reads the count and page in one read-only snapshot so
// concurrent inserts and identity merges cannot change the result between
// queries. Even a page beyond the end has an accurate total. The ID breaks
// ties when multiple nodes have the same (possibly empty) primary address.
func (s *pgStore) ListDirectoryPage(ctx context.Context, filter DirectoryFilter) ([]Node, int, error) {
	if filter.Limit <= 0 || filter.Offset < 0 {
		return nil, 0, errors.New("storage: invalid directory pagination")
	}

	var where string
	var args []any
	switch {
	case filter.Owner != "":
		// Neither anonymous nodes nor strings that PostgreSQL cannot store
		// as JSONB text can match an explicit owner.
		if (filter.Attributed != nil && !*filter.Attributed) || !utf8.ValidString(filter.Owner) || strings.IndexByte(filter.Owner, 0) >= 0 {
			return []Node{}, 0, nil
		}
		where = " WHERE " + nodeHasOwnerPredicate + " AND tags->>'owner' = $1"
		args = append(args, filter.Owner)
	case filter.Attributed != nil && *filter.Attributed:
		where = " WHERE " + nodeHasOwnerPredicate
	case filter.Attributed != nil:
		where = " WHERE NOT " + nodeHasOwnerPredicate
	}

	var total int
	nodes := []Node{}
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM nodes"+where, args...).Scan(&total); err != nil {
			return fmt.Errorf("count nodes: %w", err)
		}
		if filter.Offset >= total {
			return nil
		}

		// Keep the sort narrow even for deep offsets. Fetch complete node
		// rows only for the IDs on the requested page.
		query := `SELECT ` + nodeColumns + ` FROM nodes JOIN (
			SELECT id FROM nodes` + where + `
			ORDER BY address, id` + fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2) + `
		) page USING (id) ORDER BY address, id`
		rows, err := tx.Query(ctx, query, append(args, filter.Limit, filter.Offset)...)
		if err != nil {
			return fmt.Errorf("query nodes: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			n, err := scanNode(rows)
			if err != nil {
				return fmt.Errorf("scan node: %w", err)
			}
			nodes = append(nodes, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("storage: list directory page: %w", err)
	}
	return nodes, total, nil
}
