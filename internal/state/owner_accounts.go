package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// OwnerAccount is an owner's SFTP account; validate.OwnerAccount gives its name and UID.
type OwnerAccount struct {
	OwnerID int64
}

// CreateOwnerAccount records the owner's account.
func (s *Store) CreateOwnerAccount(ctx context.Context, ownerID int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO owner_accounts (owner_id, created_at) VALUES (?, ?)`, ownerID, s.timestamp())
	if isConstraint(err) {
		return fmt.Errorf("%w: account of owner %d", ErrConflict, ownerID)
	}
	return err
}

// GetOwnerAccount returns the owner's account.
func (s *Store) GetOwnerAccount(ctx context.Context, ownerID int64) (OwnerAccount, error) {
	var a OwnerAccount
	err := s.db.QueryRowContext(ctx, `SELECT owner_id FROM owner_accounts WHERE owner_id = ?`, ownerID).Scan(&a.OwnerID)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerAccount{}, fmt.Errorf("%w: account of owner %d", ErrNotFound, ownerID)
	}
	return a, err
}

// ListOwnerAccounts returns the owner's account, or every account for owner 0.
func (s *Store) ListOwnerAccounts(ctx context.Context, ownerID int64) ([]OwnerAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT owner_id FROM owner_accounts WHERE ? = 0 OR owner_id = ? ORDER BY owner_id`, ownerID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerAccount
	for rows.Next() {
		var a OwnerAccount
		if err := rows.Scan(&a.OwnerID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteOwnerAccount forgets the owner's account and its keys.
func (s *Store) DeleteOwnerAccount(ctx context.Context, ownerID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM owner_accounts WHERE owner_id = ?`, ownerID)
	return affectedOne(res, err, fmt.Sprintf("account of owner %d", ownerID))
}

// AddOwnerAccountKey records a public key for the owner's account.
func (s *Store) AddOwnerAccountKey(ctx context.Context, ownerID int64, publicKey, fingerprint string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO owner_account_keys (owner_id, public_key, fingerprint, created_at) VALUES (?, ?, ?, ?)`,
		ownerID, publicKey, fingerprint, s.timestamp())
	if isConstraint(err) {
		return fmt.Errorf("%w: key %s for owner %d", ErrConflict, fingerprint, ownerID)
	}
	return err
}

// RemoveOwnerAccountKey forgets one key of the owner's account.
func (s *Store) RemoveOwnerAccountKey(ctx context.Context, ownerID int64, fingerprint string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM owner_account_keys WHERE owner_id = ? AND fingerprint = ?`, ownerID, fingerprint)
	return affectedOne(res, err, "key "+fingerprint)
}

// ListOwnerAccountKeys returns the keys of the owner's account, oldest first.
func (s *Store) ListOwnerAccountKeys(ctx context.Context, ownerID int64) ([]SSHKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, public_key, fingerprint FROM owner_account_keys WHERE owner_id = ? ORDER BY id`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SSHKey
	for rows.Next() {
		var k SSHKey
		if err := rows.Scan(&k.ID, &k.PublicKey, &k.Fingerprint); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
