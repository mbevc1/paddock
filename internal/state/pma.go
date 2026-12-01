package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// PMA is the phpMyAdmin site: where it is served, which release runs, and what the last
// release check found. Versions are empty until known.
type PMA struct {
	Enabled  bool
	Hostname string
	// PanelHost is the panel's hostname, where phpMyAdmin sends people to sign in and out.
	PanelHost  string
	PHPVersion string
	// Current is the running release, and CurrentPHP the PHP versions it supports.
	Current    string
	CurrentPHP string
	// Previous is the release a rollback returns to.
	Previous    string
	PreviousPHP string
	// Latest is the newest release Paddock supports, and LatestPHP its PHP constraint.
	Latest    string
	LatestPHP string
	// NewerMajor is the newest release of a major version Paddock does not support yet.
	NewerMajor string
	// CheckedAt is zero before the first release check.
	CheckedAt time.Time
	// Notified is the latest release admins were told about.
	Notified string
}

// GetPMA returns the phpMyAdmin site.
func (s *Store) GetPMA(ctx context.Context) (PMA, error) {
	var p PMA
	var php sql.NullString
	var checked string
	err := s.db.QueryRowContext(ctx, `SELECT enabled, hostname, panel_host, php_version, current, current_php, previous, previous_php, latest,
		latest_php, newer_major, checked_at, notified FROM phpmyadmin WHERE id = 1`).
		Scan(&p.Enabled, &p.Hostname, &p.PanelHost, &php, &p.Current, &p.CurrentPHP, &p.Previous, &p.PreviousPHP, &p.Latest, &p.LatestPHP, &p.NewerMajor, &checked, &p.Notified)
	if err != nil {
		return PMA{}, err
	}
	p.PHPVersion = php.String
	if checked != "" {
		if p.CheckedAt, err = parseTime(checked); err != nil {
			return PMA{}, err
		}
	}
	return p, nil
}

// SetPMASite records whether the site is enabled, where it and the panel are served, and its
// PHP version. A hostname a vhost already uses is refused with ErrConflict.
func (s *Store) SetPMASite(ctx context.Context, enabled bool, hostname, panelHost, php string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if hostname != "" {
			var n int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM domains WHERE name = ?`, hostname).Scan(&n)
			if err == nil {
				return fmt.Errorf("%w: domain %s is used by a vhost", ErrConflict, hostname)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE phpmyadmin SET enabled = ?, hostname = ?, panel_host = ?, php_version = ? WHERE id = 1`,
			enabled, hostname, panelHost, sql.NullString{String: php, Valid: php != ""})
		if isConstraint(err) {
			return fmt.Errorf("%w: PHP %s is not installed", ErrConflict, php)
		}
		return err
	})
}

// SetPMARelease records the running release and the one a rollback returns to, each with the
// PHP versions it supports.
func (s *Store) SetPMARelease(ctx context.Context, current, currentPHP, previous, previousPHP string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE phpmyadmin SET current = ?, current_php = ?, previous = ?, previous_php = ? WHERE id = 1`,
		current, currentPHP, previous, previousPHP)
	return err
}

// SetPMACheck records what a release check found.
func (s *Store) SetPMACheck(ctx context.Context, latest, latestPHP, newerMajor string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE phpmyadmin SET latest = ?, latest_php = ?, newer_major = ?, checked_at = ? WHERE id = 1`,
		latest, latestPHP, newerMajor, at.UTC().Format(time.RFC3339Nano))
	return err
}

// SetPMANotified records the release admins were last told about.
func (s *Store) SetPMANotified(ctx context.Context, version string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE phpmyadmin SET notified = ? WHERE id = 1`, version)
	return err
}

// PMAUser is a temporary MariaDB account phpMyAdmin signs in with.
type PMAUser struct {
	Name      string
	VhostN    int
	ExpiresAt time.Time
}

// AddPMAUser records a temporary account while its vhost has fewer than limit unexpired at
// now, and refuses with a LimitError otherwise.
func (s *Store) AddPMAUser(ctx context.Context, u PMAUser, now time.Time, limit int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pma_users WHERE vhost_n = ? AND expires_at > ?`,
			u.VhostN, now.UTC().Format(time.RFC3339Nano)).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			return &LimitError{Resource: ResourcePMAUsers, Limit: limit}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO pma_users (name, vhost_n, expires_at) VALUES (?, ?, ?)`,
			u.Name, u.VhostN, u.ExpiresAt.UTC().Format(time.RFC3339Nano))
		return err
	})
}

// ListPMAUsers returns the temporary accounts of vhost n, or of every vhost for n 0; with
// expiredBy set, only those expired by then.
func (s *Store) ListPMAUsers(ctx context.Context, n int, expiredBy time.Time) ([]PMAUser, error) {
	q, args := `SELECT name, vhost_n, expires_at FROM pma_users WHERE 1 = 1`, []any{}
	if n != 0 {
		q += ` AND vhost_n = ?`
		args = append(args, n)
	}
	if !expiredBy.IsZero() {
		q += ` AND expires_at <= ?`
		args = append(args, expiredBy.UTC().Format(time.RFC3339Nano))
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PMAUser
	for rows.Next() {
		var u PMAUser
		var ts string
		if err := rows.Scan(&u.Name, &u.VhostN, &ts); err != nil {
			return nil, err
		}
		if u.ExpiresAt, err = parseTime(ts); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeletePMAUser forgets a temporary account; a missing one is not an error.
func (s *Store) DeletePMAUser(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM pma_users WHERE name = ?`, name)
	return err
}
