package storage

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// An unresolved address can have no row to lock. All writers first serialize
// by address and then by key. Different keys can still legitimately share an
// address. The unmodified first spelling remains available for display.
var errIdentityChanged = errors.New("storage: identity changed during upsert")

// ErrOwnerConflict leaves both identities and their approvals intact so an
// operator can reconcile ownership before allowing the merge.
var ErrOwnerConflict = errors.New("storage: cannot merge nodes with different owners")

func retryIdentity(err error) bool {
	if errors.Is(err, errIdentityChanged) {
		return true
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return false
	}
	// A pre-upgrade writer may race a key insert or take locks in the old
	// order. Retry only a transaction known to have been aborted.
	return pg.Code == "40001" || pg.Code == "40P01" || (pg.Code == "23505" && pg.ConstraintName == "idx_nodes_public_key_unique")
}

func (s *pgStore) identityTx(ctx context.Context, address string, key []byte, apply func(pgx.Tx) (Node, error)) (Node, error) {
	for attempt := 1; ; attempt++ {
		var result Node
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if address != "" {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "netmap:address:"+strings.ToLower(address)); err != nil {
					return fmt.Errorf("storage: lock address: %w", err)
				}
			}
			if len(key) > 0 {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "netmap:key:"+hex.EncodeToString(key)); err != nil {
					return fmt.Errorf("storage: lock key: %w", err)
				}
			}
			var err error
			result, err = apply(tx)
			return err
		})
		if err == nil {
			return result, nil
		}
		if attempt >= 3 || !retryIdentity(err) || ctx.Err() != nil {
			return Node{}, err
		}
	}
}

func nodeAtAddress(ctx context.Context, tx pgx.Tx, address string) (uuid.UUID, error) {
	id, _, err := addressAssociation(ctx, tx, address)
	return id, err
}

// Prefer an unresolved placeholder for promotion. For reused addresses the
// most recently observed association wins, with a stable tie breaker.
// The primary-address fallback covers old rows without an alias and matches
// case variants without changing stored addresses or imposing uniqueness.
func addressAssociation(ctx context.Context, tx pgx.Tx, address string) (uuid.UUID, time.Time, error) {
	var id uuid.UUID
	var seen time.Time
	err := tx.QueryRow(ctx, `
        SELECT n.id,a.last_seen FROM node_addresses a JOIN nodes n ON n.id=a.node_id
        WHERE a.address IN ($1,$2)
        ORDER BY (n.public_key IS NULL) DESC,a.last_seen DESC,n.id LIMIT 1`, address, strings.ToLower(address)).Scan(&id, &seen)
	if errors.Is(err, pgx.ErrNoRows) {
		predicate := "lower(address)=lower($1)"
		if _, err := netip.ParseAddrPort(address); err == nil {
			predicate = "address=$1"
		}
		err = tx.QueryRow(ctx, `SELECT id,last_seen FROM nodes WHERE `+predicate+`
            ORDER BY (public_key IS NULL) DESC,last_seen DESC,id LIMIT 1`, address).Scan(&id, &seen)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, time.Time{}, nil
	}
	if err != nil {
		return uuid.Nil, time.Time{}, fmt.Errorf("storage: lookup address: %w", err)
	}
	return id, seen, nil
}

// UpsertReportedNode uses the same identity locks and approval rules as local
// discovery and confirmation. Only the time of the sighting differs.
func (s *pgStore) UpsertReportedNode(ctx context.Context, address string, publicKey []byte, observedAt *time.Time) (Node, error) {
	if len(publicKey) == 0 {
		return s.discoverNode(ctx, address, DiscoverySourceP2P, nil, nil, observedAt)
	}
	if address == "" {
		return Node{}, errors.New("storage: address is required")
	}
	return s.confirmNode(ctx, address, publicKey, DiscoverySourceP2P, observedAt)
}

func (s *pgStore) UpsertDiscoveredNode(ctx context.Context, address string, source DiscoverySource, tags map[string]any, label *string) (Node, error) {
	return s.discoverNode(ctx, address, source, tags, label, nil)
}

func (s *pgStore) discoverNode(ctx context.Context, address string, source DiscoverySource, tags map[string]any, label *string, observedAt *time.Time) (Node, error) {
	if address == "" {
		return Node{}, errors.New("storage: address is required")
	}
	if source == "" {
		return Node{}, errors.New("storage: discovery_source is required")
	}
	return s.identityTx(ctx, address, nil, func(tx pgx.Tx) (Node, error) {
		id, err := nodeAtAddress(ctx, tx, address)
		if err != nil {
			return Node{}, err
		}
		return writeDiscoveryAt(ctx, tx, id, address, source, tags, label, observedAt)
	})
}

// Registration finalization has already locked and resolved the address.
func writeDiscovery(ctx context.Context, tx pgx.Tx, id uuid.UUID, address string, source DiscoverySource, tags map[string]any, label *string) (Node, error) {
	return writeDiscoveryAt(ctx, tx, id, address, source, tags, label, nil)
}

func writeDiscoveryAt(ctx context.Context, tx pgx.Tx, id uuid.UUID, address string, source DiscoverySource, tags map[string]any, label *string, observedAt *time.Time) (Node, error) {
	if tags == nil {
		tags = map[string]any{}
	}
	raw, err := json.Marshal(tags)
	if err != nil {
		return Node{}, fmt.Errorf("storage: marshal tags: %w", err)
	}
	var row pgx.Row
	if id == uuid.Nil {
		row = tx.QueryRow(ctx, `INSERT INTO nodes (address,discovery_source,tags,label,first_seen,last_seen)
            VALUES ($1,$2,$3,$4,LEAST($5::timestamptz,statement_timestamp()),LEAST($5::timestamptz,statement_timestamp()))
            RETURNING `+nodeColumns, address, source, raw, label, observedAt)
	} else {
		row = tx.QueryRow(ctx, `UPDATE nodes SET
            discovery_source=CASE WHEN discovery_source=$1 THEN discovery_source ELSE 'both' END,
            tags=tags||$2, label=COALESCE($3,label),
            last_seen=GREATEST(last_seen,LEAST($5::timestamptz,statement_timestamp()))
            WHERE id=$4 RETURNING `+nodeColumns, source, raw, label, id, observedAt)
	}
	node, err := scanNode(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, errIdentityChanged
	}
	if err != nil {
		return Node{}, fmt.Errorf("storage: upsert discovery: %w", err)
	}
	if err := ensureNodeAddress(ctx, tx, node.ID, address, observedAt); err != nil {
		return Node{}, err
	}
	return node, nil
}

// UpsertConfirmedNode promotes an unclaimed placeholder, merges it into an
// existing key, or adds an address to the specified key. An address belonging
// to a different confirmed key remains part of that key's history.
func (s *pgStore) UpsertConfirmedNode(ctx context.Context, address string, key []byte, source DiscoverySource) (Node, error) {
	if address == "" {
		return Node{}, errors.New("storage: address is required")
	}
	return s.confirmNode(ctx, address, key, source, nil)
}

func (s *pgStore) UpsertConfirmedNodeByPubKey(ctx context.Context, key []byte, source DiscoverySource) (Node, error) {
	return s.confirmNode(ctx, "", key, source, nil)
}

func (s *pgStore) confirmNode(ctx context.Context, address string, key []byte, source DiscoverySource, observedAt *time.Time) (Node, error) {
	if len(key) == 0 {
		return Node{}, errors.New("storage: public_key is required")
	}
	if source == "" {
		return Node{}, errors.New("storage: discovery_source is required")
	}
	return s.identityTx(ctx, address, key, func(tx pgx.Tx) (Node, error) {
		var addrID uuid.UUID
		var addrSeen time.Time
		if address != "" {
			var err error
			addrID, addrSeen, err = addressAssociation(ctx, tx, address)
			if err != nil {
				return Node{}, err
			}
		}
		// Lock all affected node rows in ID order before touching any alias
		// row. Read the current keys under the lock, including after waiting
		// for a promotion or a concurrent merge.
		rows, err := tx.Query(ctx, `SELECT `+nodeColumns+` FROM nodes
            WHERE id=$1 OR public_key=$2 ORDER BY id FOR UPDATE`, addrID, key)
		if err != nil {
			return Node{}, fmt.Errorf("storage: lock identities: %w", err)
		}
		var known, atAddr Node
		for rows.Next() {
			n, err := scanNode(rows)
			if err != nil {
				rows.Close()
				return Node{}, err
			}
			if n.ID == addrID {
				atAddr = n
			}
			if bytes.Equal(n.PublicKey, key) {
				known = n
			}
		}
		if err := rows.Err(); err != nil {
			return Node{}, fmt.Errorf("storage: read identities: %w", err)
		}
		if addrID != uuid.Nil && atAddr.ID == uuid.Nil {
			return Node{}, errIdentityChanged
		}
		// A registration or discovery may postdate this buffered confirmation.
		// Keep the historical association without transferring the newer
		// placeholder's owner, approvals or observations to the old key.
		placeholder := atAddr.ID != uuid.Nil && atAddr.PublicKey == nil &&
			(observedAt == nil || (!observedAt.Before(addrSeen) && !observedAt.Before(atAddr.LastSeen)))
		id := known.ID
		switch {
		case id != uuid.Nil && placeholder:
			if err := mergeRegistration(ctx, tx, known, atAddr); err != nil {
				return Node{}, err
			}
			if err := mergeNodeInto(ctx, tx, addrID, id); err != nil {
				return Node{}, err
			}
			fallthrough
		case id != uuid.Nil:
			if err := bumpNodeSeen(ctx, tx, id, source, observedAt); err != nil {
				return Node{}, err
			}
		case placeholder:
			tag, err := tx.Exec(ctx, `UPDATE nodes SET public_key=$1,
                discovery_source=CASE WHEN discovery_source=$2 THEN discovery_source ELSE 'both' END,
                last_seen=GREATEST(last_seen,LEAST($4::timestamptz,statement_timestamp()))
                WHERE id=$3 AND public_key IS NULL`, key, source, addrID, observedAt)
			if err != nil {
				return Node{}, fmt.Errorf("storage: promote placeholder: %w", err)
			}
			if tag.RowsAffected() != 1 {
				return Node{}, errIdentityChanged
			}
			id = addrID
		default:
			if err := tx.QueryRow(ctx, `INSERT INTO nodes (address,public_key,discovery_source,first_seen,last_seen)
                VALUES ($1,$2,$3,LEAST($4::timestamptz,statement_timestamp()),LEAST($4::timestamptz,statement_timestamp()))
                RETURNING id`, address, key, source, observedAt).Scan(&id); err != nil {
				return Node{}, fmt.Errorf("storage: insert confirmed node: %w", err)
			}
		}
		if address != "" {
			if err := ensureNodeAddress(ctx, tx, id, address, observedAt); err != nil {
				return Node{}, err
			}
		}
		return getNodeByID(ctx, tx, id)
	})
}

// Keep existing identity metadata on ordinary key collisions. A registration
// adds its owner, label, discovery source and opt-in to a previously unowned
// survivor. An explicit collector role and pool ownership must survive either
// direction of a merge.
func mergeRegistration(ctx context.Context, tx pgx.Tx, known, alias Node) error {
	owner, _ := known.Tags["owner"].(string)
	other, _ := alias.Tags["owner"].(string)
	if owner != "" && other != "" && owner != other {
		return ErrOwnerConflict
	}
	if alias.WalletHTTPPort != nil {
		endpoint, ok := alias.WalletEndpoint()
		if !ok {
			return ErrWalletTargetChanged
		}
		if existing, hasWallet := known.WalletEndpoint(); hasWallet && endpoint != existing {
			return ErrWalletTargetChanged
		}
		// A historical port-only approval used this placeholder's primary
		// host. Preserve that endpoint when the surviving primary differs.
		host, _, err := net.SplitHostPort(endpoint)
		if err != nil {
			return ErrWalletTargetChanged
		}
		if _, err := tx.Exec(ctx, `UPDATE nodes SET wallet_http_host=$2,wallet_http_port=$3 WHERE id=$1`,
			known.ID, host, alias.WalletHTTPPort); err != nil {
			return fmt.Errorf("storage: preserve wallet approval: %w", err)
		}
	}
	// Merge arbitrary metadata in PostgreSQL to preserve unrecognized
	// JSON types and numerical precision. Apply only explicit overrides.
	extra := map[string]any{}
	if owner == "" && other != "" {
		extra["owner"] = other
	}
	if alias.Tags["role"] == "collector" {
		extra["role"] = "collector"
	}
	if alias.Tags["pool_owned"] == true {
		extra["pool_owned"] = true
	}
	raw, err := json.Marshal(extra)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
        UPDATE nodes c SET tags=p.tags || c.tags || $3::jsonb,
            label=COALESCE(c.label,p.label),
            discovery_source=CASE WHEN c.discovery_source=p.discovery_source THEN c.discovery_source ELSE 'both' END,
            first_seen=LEAST(c.first_seen,p.first_seen)
        FROM nodes p WHERE c.id=$1 AND p.id=$2`, known.ID, alias.ID, raw)
	if err != nil {
		return fmt.Errorf("storage: preserve registration: %w", err)
	}
	return nil
}
