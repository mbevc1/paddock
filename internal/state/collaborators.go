package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// OwnerUser is one of an owner's panel users as the panel reports them.
type OwnerUser struct {
	ID       int64
	Disabled bool
}

// UserAccess is what the agent knows of an owner user making a call.
type UserAccess struct {
	// Synced is whether the panel has reported the owner's users at all.
	Synced bool
	// Known is whether the user is one of the owner's users.
	Known    bool
	Primary  bool
	Disabled bool
}

// CountCollaborators returns how many users an owner has besides its primary user, disabled
// ones included.
func (s *Store) CountCollaborators(ctx context.Context, ownerID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM owner_users u JOIN owners o ON o.id = u.owner_id
		WHERE u.owner_id = ? AND u.user_id IS NOT o.primary_user_id`, ownerID).Scan(&n)
	return n, err
}

// SyncOwnerUsers replaces the agent's copy of an owner's users. A user no longer listed loses
// their grants and the SSH keys they added.
func (s *Store) SyncOwnerUsers(ctx context.Context, ownerID, primary int64, users []OwnerUser) error {
	found := false
	for _, u := range users {
		if u.ID <= 0 {
			return fmt.Errorf("user ID %d must be positive", u.ID)
		}
		found = found || u.ID == primary
	}
	if !found {
		return fmt.Errorf("primary user %d is not among owner %d's users", primary, ownerID)
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE owners SET primary_user_id = ? WHERE id = ?`, primary, ownerID)
		if err := affectedOne(res, err, fmt.Sprintf("owner %d", ownerID)); err != nil {
			return err
		}
		keep := map[int64]bool{}
		for _, u := range users {
			keep[u.ID] = true
			if _, err := tx.ExecContext(ctx, `INSERT INTO owner_users (user_id, owner_id, disabled) VALUES (?, ?, ?)
				ON CONFLICT (user_id) DO UPDATE SET disabled = excluded.disabled WHERE owner_users.owner_id = excluded.owner_id`,
				u.ID, ownerID, u.Disabled); err != nil {
				return err
			}
			var owner int64
			if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM owner_users WHERE user_id = ?`, u.ID).Scan(&owner); err != nil {
				return err
			}
			if owner != ownerID {
				return fmt.Errorf("%w: user %d belongs to owner %d", ErrConflict, u.ID, owner)
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT user_id FROM owner_users WHERE owner_id = ?`, ownerID)
		if err != nil {
			return err
		}
		var gone []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			if !keep[id] {
				gone = append(gone, id)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, id := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM owner_users WHERE user_id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// OwnerUserAccess reports what the agent knows of user userID calling as owner ownerID. An
// owner that does not exist is reported as not synced, so its calls fail where they would
// have.
func (s *Store) OwnerUserAccess(ctx context.Context, ownerID, userID int64) (UserAccess, error) {
	var primary sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT primary_user_id FROM owners WHERE id = ?`, ownerID).Scan(&primary)
	if errors.Is(err, sql.ErrNoRows) {
		return UserAccess{}, nil
	}
	if err != nil || !primary.Valid {
		return UserAccess{}, err
	}
	a := UserAccess{Synced: true}
	err = s.db.QueryRowContext(ctx, `SELECT disabled FROM owner_users WHERE user_id = ? AND owner_id = ?`, userID, ownerID).Scan(&a.Disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return a, nil
	case err != nil:
		return UserAccess{}, err
	}
	a.Known, a.Primary = true, primary.Int64 == userID
	return a, nil
}

// SetGrants replaces the vhosts a collaborator may use, all of which must be the owner's. It
// drops the collaborator's SSH keys from vhosts taken away and returns those vhosts.
func (s *Store) SetGrants(ctx context.Context, ownerID, userID int64, vhosts []int) ([]int, error) {
	var revoked []int
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var primary sql.NullInt64
		var owner int64
		err := tx.QueryRowContext(ctx, `SELECT u.owner_id, o.primary_user_id FROM owner_users u JOIN owners o ON o.id = u.owner_id
			WHERE u.user_id = ?`, userID).Scan(&owner, &primary)
		if errors.Is(err, sql.ErrNoRows) || err == nil && owner != ownerID {
			return fmt.Errorf("%w: owner %d has no user %d", ErrNotFound, ownerID, userID)
		}
		if err != nil {
			return err
		}
		if primary.Valid && primary.Int64 == userID {
			return fmt.Errorf("%w: user %d is the owner's primary user, who has every vhost", ErrConflict, userID)
		}
		want := map[int]bool{}
		for _, n := range vhosts {
			var o int64
			err := tx.QueryRowContext(ctx, `SELECT owner_id FROM vhosts WHERE n = ?`, n).Scan(&o)
			if errors.Is(err, sql.ErrNoRows) || err == nil && o != ownerID {
				return fmt.Errorf("%w: owner %d has no vhost %d", ErrNotFound, ownerID, n)
			}
			if err != nil {
				return err
			}
			want[n] = true
		}
		old, err := grantedTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		for _, n := range old {
			if want[n] {
				continue
			}
			revoked = append(revoked, n)
			if _, err := tx.ExecContext(ctx, `DELETE FROM collaborator_grants WHERE user_id = ? AND vhost_n = ?`, userID, n); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_keys WHERE added_by = ?
				AND account IN (SELECT name FROM access_accounts WHERE vhost_n = ?)`, userID, n); err != nil {
				return err
			}
		}
		for n := range want {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO collaborator_grants (user_id, vhost_n) VALUES (?, ?)`, userID, n); err != nil {
				return err
			}
		}
		return nil
	})
	return revoked, err
}

// GrantedVhosts returns the vhost numbers granted to a collaborator, in order.
func (s *Store) GrantedVhosts(ctx context.Context, userID int64) ([]int, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	return grantedTx(ctx, tx, userID)
}

func grantedTx(ctx context.Context, tx *sql.Tx, userID int64) ([]int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT vhost_n FROM collaborator_grants WHERE user_id = ? ORDER BY vhost_n`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// OwnerGrants returns, for each of an owner's collaborators with grants, the IDs of the vhosts
// granted to them.
func (s *Store) OwnerGrants(ctx context.Context, ownerID int64) (map[int64][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.user_id, v.id FROM collaborator_grants g JOIN vhosts v ON v.n = g.vhost_n
		JOIN owner_users u ON u.user_id = g.user_id WHERE u.owner_id = ? ORDER BY g.user_id, v.n`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var user int64
		var id string
		if err := rows.Scan(&user, &id); err != nil {
			return nil, err
		}
		out[user] = append(out[user], id)
	}
	return out, rows.Err()
}

// Granted reports whether vhost n is granted to a collaborator.
func (s *Store) Granted(ctx context.Context, userID int64, n int) (bool, error) {
	var x int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM collaborator_grants WHERE user_id = ? AND vhost_n = ?`, userID, n).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SSHKeyAddedBy returns the collaborator who added a key, or 0 when the primary user or an
// admin did.
func (s *Store) SSHKeyAddedBy(ctx context.Context, account, fingerprint string) (int64, error) {
	var by sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT added_by FROM ssh_keys WHERE account = ? AND fingerprint = ?`, account, fingerprint).Scan(&by)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: key %s", ErrNotFound, fingerprint)
	}
	return by.Int64, err
}
