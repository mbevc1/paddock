package state

import (
	"context"
	"database/sql"
	"time"
)

// CertFailure is a certificate mod_md failed to obtain for a managed domain. NotAfter is the
// expiry of the certificate the domain had then, zero when it had none.
type CertFailure struct {
	Name     string
	Error    string
	NotAfter time.Time
}

// CertFailures returns the remembered failures by domain name.
func (s *Store) CertFailures(ctx context.Context) (map[string]CertFailure, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, error, not_after FROM cert_failures`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CertFailure{}
	for rows.Next() {
		var f CertFailure
		var notAfter sql.NullString
		if err := rows.Scan(&f.Name, &f.Error, &notAfter); err != nil {
			return nil, err
		}
		if notAfter.Valid {
			if f.NotAfter, err = parseTime(notAfter.String); err != nil {
				return nil, err
			}
		}
		out[f.Name] = f
	}
	return out, rows.Err()
}

// SetCertFailure records or replaces the failure of f.Name.
func (s *Store) SetCertFailure(ctx context.Context, f CertFailure) error {
	var notAfter sql.NullString
	if !f.NotAfter.IsZero() {
		notAfter = sql.NullString{String: f.NotAfter.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cert_failures (name, error, not_after) VALUES (?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET error = excluded.error, not_after = excluded.not_after`, f.Name, f.Error, notAfter)
	return err
}

// DeleteCertFailure forgets the failure of name.
func (s *Store) DeleteCertFailure(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM cert_failures WHERE name = ?`, name)
	return err
}
