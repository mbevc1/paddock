package state

import (
	"context"
	"fmt"
)

// CreateOwnerLibrary records the owner's library.
func (s *Store) CreateOwnerLibrary(ctx context.Context, ownerID int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO owner_libraries (owner_id, created_at) VALUES (?, ?)`, ownerID, s.timestamp())
	if isConstraint(err) {
		return fmt.Errorf("%w: library of owner %d", ErrConflict, ownerID)
	}
	return err
}

// HasOwnerLibrary reports whether the owner has a library.
func (s *Store) HasOwnerLibrary(ctx context.Context, ownerID int64) (bool, error) {
	libs, err := s.ListOwnerLibraries(ctx, ownerID)
	return len(libs) == 1, err
}

// ListOwnerLibraries returns the IDs of owners with a library: the owner's own, or every one
// for owner 0.
func (s *Store) ListOwnerLibraries(ctx context.Context, ownerID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT owner_id FROM owner_libraries WHERE ? = 0 OR owner_id = ? ORDER BY owner_id`, ownerID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteOwnerLibrary forgets the owner's library.
func (s *Store) DeleteOwnerLibrary(ctx context.Context, ownerID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM owner_libraries WHERE owner_id = ?`, ownerID)
	return affectedOne(res, err, fmt.Sprintf("library of owner %d", ownerID))
}
