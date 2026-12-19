package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SetInvitation gives user id an invitation with tokenHash, replacing any earlier one.
func (s *Store) SetInvitation(ctx context.Context, id int64, tokenHash string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO invitations (user_id, token_hash, expires_at) VALUES (?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at`,
		id, tokenHash, s.ts(expires))
	return err
}

// DeleteInvitation removes user id's invitation, if any.
func (s *Store) DeleteInvitation(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM invitations WHERE user_id = ?`, id)
	return err
}

// InvitedUser returns the user whose unexpired invitation has tokenHash.
func (s *Store) InvitedUser(ctx context.Context, tokenHash string) (User, error) {
	var u User
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, err := invitedID(ctx, tx, tokenHash, s.now())
		if err != nil {
			return err
		}
		u, err = scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
		return err
	})
	return u, err
}

// AcceptInvitation sets the password of the user whose unexpired invitation has tokenHash and
// uses the invitation up.
func (s *Store) AcceptInvitation(ctx context.Context, tokenHash, passwordHash string) (User, error) {
	var u User
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, err := invitedID(ctx, tx, tokenHash, s.now())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?`,
			passwordHash, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM invitations WHERE user_id = ?`, id); err != nil {
			return err
		}
		u, err = scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
		return err
	})
	return u, err
}

func invitedID(ctx context.Context, tx *sql.Tx, tokenHash string, now time.Time) (int64, error) {
	var id int64
	var expires sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT user_id, expires_at FROM invitations WHERE token_hash = ?`, tokenHash).Scan(&id, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: invitation", ErrNotFound)
	}
	if err != nil {
		return 0, err
	}
	at, err := parseTS(expires)
	if err != nil {
		return 0, err
	}
	if !now.Before(at) {
		return 0, fmt.Errorf("%w: invitation expired", ErrNotFound)
	}
	return id, nil
}

// Invitations returns when each of an owner's open invitations expires, by user ID, expired
// ones included.
func (s *Store) Invitations(ctx context.Context, ownerID int64) (map[int64]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT i.user_id, i.expires_at FROM invitations i JOIN users u ON u.id = i.user_id
		WHERE u.owner_id = ?`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]time.Time{}
	for rows.Next() {
		var id int64
		var expires sql.NullString
		if err := rows.Scan(&id, &expires); err != nil {
			return nil, err
		}
		if out[id], err = parseTS(expires); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}
