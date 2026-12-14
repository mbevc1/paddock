package state

import (
	"context"
	"time"
)

// SQLSrv is whether PHP's SQL Server support is on, and who accepted Microsoft's license.
type SQLSrv struct {
	Enabled    bool
	AcceptedBy int64
	AcceptedAt time.Time
}

// GetSQLSrv returns the SQL Server support setting.
func (s *Store) GetSQLSrv(ctx context.Context) (SQLSrv, error) {
	var out SQLSrv
	var at string
	if err := s.db.QueryRowContext(ctx, `SELECT enabled, accepted_by, accepted_at FROM sqlsrv WHERE id = 1`).Scan(&out.Enabled, &out.AcceptedBy, &at); err != nil {
		return SQLSrv{}, err
	}
	if at != "" {
		t, err := parseTime(at)
		if err != nil {
			return SQLSrv{}, err
		}
		out.AcceptedAt = t
	}
	return out, nil
}

// EnableSQLSrv turns SQL Server support on, recording the admin who accepted the license. On
// support already on it keeps the first acceptance.
func (s *Store) EnableSQLSrv(ctx context.Context, adminID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sqlsrv SET accepted_by = CASE enabled WHEN 1 THEN accepted_by ELSE ? END,
		accepted_at = CASE enabled WHEN 1 THEN accepted_at ELSE ? END, enabled = 1 WHERE id = 1`, adminID, s.timestamp())
	return err
}

// DisableSQLSrv turns SQL Server support off; the record of who accepted the license stays.
func (s *Store) DisableSQLSrv(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sqlsrv SET enabled = 0 WHERE id = 1`)
	return err
}

// SetPHPSQLSrv records whether a PHP version has the sqlsrv package installed.
func (s *Store) SetPHPSQLSrv(ctx context.Context, version string, installed bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE php_versions SET sqlsrv = ? WHERE version = ?`, installed, version)
	return affectedOne(res, err, "PHP version "+version)
}

// PHPSQLSrv returns, for each installed PHP version, whether it has the sqlsrv package.
func (s *Store) PHPSQLSrv(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, sqlsrv FROM php_versions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v string
		var on bool
		if err := rows.Scan(&v, &on); err != nil {
			return nil, err
		}
		out[v] = on
	}
	return out, rows.Err()
}
