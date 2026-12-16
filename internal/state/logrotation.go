package state

import "context"

// LogRotation is how the agent rotates site logs: copies are kept KeepDays days after their
// last write, and a log rotates before its day is over once it reaches RotateMB.
type LogRotation struct {
	KeepDays int
	RotateMB int
}

// LogRotation returns the site log rotation settings.
func (s *Store) LogRotation(ctx context.Context) (LogRotation, error) {
	var lr LogRotation
	err := s.db.QueryRowContext(ctx, `SELECT keep_days, rotate_mb FROM log_rotation WHERE id = 1`).Scan(&lr.KeepDays, &lr.RotateMB)
	return lr, err
}

// SetLogRotation stores the site log rotation settings; the caller validates them.
func (s *Store) SetLogRotation(ctx context.Context, lr LogRotation) error {
	_, err := s.db.ExecContext(ctx, `UPDATE log_rotation SET keep_days = ?, rotate_mb = ? WHERE id = 1`, lr.KeepDays, lr.RotateMB)
	return err
}
