package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrSubmissionChanged   = errors.New("submission changed or already reviewed")
	ErrAddressOptedIn      = errors.New("this address has since become publicly registered — reject this submission instead of approving it")
	ErrWalletTargetChanged = errors.New("wallet endpoint or identity changed during review")
)

// WalletEndpoint is the explicitly approved or operator-configured endpoint.
// Port-only data written by previous versions uses the original node host.
func (n Node) WalletEndpoint() (string, bool) {
	if n.WalletHTTPPort == nil {
		return "", false
	}
	host := ""
	if n.WalletHTTPHost != nil {
		host = *n.WalletHTTPHost
	} else {
		host, _, _ = net.SplitHostPort(n.Address)
	}
	if host == "" {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(*n.WalletHTTPPort)), true
}

// FinalizeRegistration serializes with discovery and confirmation. Each
// resubmission advances submitted_at even when the form data is identical.
// A rejected, edited or already-public address must have no new side effects.
func (s *pgStore) FinalizeRegistration(ctx context.Context, expected PendingSubmission) (Node, PendingSubmission, error) {
	var approved PendingSubmission
	node, err := s.identityTx(ctx, expected.Address, nil, func(tx pgx.Tx) (Node, error) {
		current, err := scanPendingSubmission(tx.QueryRow(ctx, `SELECT `+pendingSubmissionColumns+`
            FROM pending_submissions WHERE id=$1 AND status='pending' AND address=$2
              AND submitted_at=$3 AND label IS NOT DISTINCT FROM $4 AND owner_tag IS NOT DISTINCT FROM $5
            FOR UPDATE`, expected.ID, expected.Address, expected.SubmittedAt, expected.Label, expected.OwnerTag))
		if errors.Is(err, pgx.ErrNoRows) {
			return Node{}, ErrSubmissionChanged
		}
		if err != nil {
			return Node{}, fmt.Errorf("storage: lock submission: %w", err)
		}
		// Requests for different aliases of a single identity can hold
		// different address locks. Serialize their final opt-in checks.
		id, err := nodeAtAddress(ctx, tx, current.Address)
		if err != nil {
			return Node{}, err
		}
		if id != uuid.Nil {
			n, err := scanNode(tx.QueryRow(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id=$1 FOR UPDATE`, id))
			if errors.Is(err, pgx.ErrNoRows) {
				return Node{}, errIdentityChanged
			}
			if err != nil {
				return Node{}, err
			}
			if n.DiscoverySource != DiscoverySourceP2P {
				return Node{}, ErrAddressOptedIn
			}
			if owner, _ := n.Tags["owner"].(string); owner != "" && current.OwnerTag != nil && *current.OwnerTag != "" && *current.OwnerTag != owner {
				return Node{}, ErrOwnerConflict
			}
		}
		optedIn, err := isAddressPubliclyOptedIn(ctx, tx, current.Address)
		if err != nil {
			return Node{}, err
		}
		if optedIn {
			return Node{}, ErrAddressOptedIn
		}
		tags := map[string]any{}
		if current.OwnerTag != nil && *current.OwnerTag != "" {
			tags["owner"] = *current.OwnerTag
		}
		node, err := writeDiscovery(ctx, tx, id, current.Address, DiscoverySourceRegistry, tags, current.Label)
		if err != nil {
			return Node{}, err
		}
		approved, err = scanPendingSubmission(tx.QueryRow(ctx, `
            UPDATE pending_submissions SET status='approved',reviewed_at=statement_timestamp(),promoted_node_id=$2
            WHERE id=$1 AND status='pending' RETURNING `+pendingSubmissionColumns, current.ID, node.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return Node{}, ErrSubmissionChanged
		}
		if err != nil {
			return Node{}, fmt.Errorf("storage: approve submission: %w", err)
		}
		return node, nil
	})
	if err != nil {
		return Node{}, PendingSubmission{}, err
	}
	return node, approved, nil
}

// FinalizeWalletRegistration runs only after the caller's synchronous probe.
// No database lock or connection is held during the probe. Re-resolve the
// host and lock the target before conditionally claiming the exact submission
// version. Neither the decision nor the endpoint is visible on a failed commit.
func (s *pgStore) FinalizeWalletRegistration(ctx context.Context, expected PendingWalletSubmission, probed Node, outcome WalletProbeOutcome) (Node, PendingWalletSubmission, error) {
	var node Node
	var approved PendingWalletSubmission
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		current, found, err := findNodeByHost(ctx, tx, expected.Host, true)
		if err != nil {
			return err
		}
		if !found || current.ID != probed.ID || !bytes.Equal(current.PublicKey, probed.PublicKey) {
			return ErrWalletTargetChanged
		}
		before, hadWallet := probed.WalletEndpoint()
		now, hasWallet := current.WalletEndpoint()
		if hadWallet != hasWallet || before != now {
			return ErrWalletTargetChanged
		}
		approved, err = scanPendingWalletSubmission(tx.QueryRow(ctx, `
            UPDATE pending_wallet_submissions SET status='approved',reviewed_at=statement_timestamp(),
                promoted_node_id=$2,probe_succeeded=true,probe_checked_at=statement_timestamp(),
                probe_is_synced=$3,probe_height=$4
            WHERE id=$1 AND status='pending' AND host=$5 AND wallet_http_port=$6 AND submitted_at=$7
            RETURNING `+pendingWalletSubmissionColumns,
			expected.ID, current.ID, outcome.IsSynced, outcome.Height, expected.Host, expected.WalletHTTPPort, expected.SubmittedAt))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSubmissionChanged
		}
		if err != nil {
			return fmt.Errorf("storage: approve wallet submission: %w", err)
		}
		node, err = scanNode(tx.QueryRow(ctx, `
            UPDATE nodes SET wallet_http_host=$2,wallet_http_port=$3 WHERE id=$1 RETURNING `+nodeColumns,
			current.ID, approved.Host, approved.WalletHTTPPort))
		if err != nil {
			return fmt.Errorf("storage: save approved wallet endpoint: %w", err)
		}
		return nil
	})
	if err != nil {
		return Node{}, PendingWalletSubmission{}, err
	}
	return node, approved, nil
}
