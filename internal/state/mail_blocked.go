package state

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const metaMailBlockedCursor = "mail_blocked_cursor"

// MailBlocked is one connection to a mail port that the firewall refused to UID.
type MailBlocked struct {
	UID     int
	At      time.Time
	Address string
	Port    int
}

// MailBlockedCursor returns the journal cursor after the last kernel log line read.
func (s *Store) MailBlockedCursor(ctx context.Context) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM agent_meta WHERE key = ?`, metaMailBlockedCursor).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// AddMailBlocked records rows and the cursor after them in one transaction, so no line is
// counted twice, and drops attempts before keepSince.
func (s *Store) AddMailBlocked(ctx context.Context, rows []MailBlocked, cursor string, keepSince time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO mail_blocked (uid, at_us, address, port) VALUES (?, ?, ?, ?)`,
				r.UID, r.At.UnixMicro(), r.Address, r.Port); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mail_blocked WHERE at_us < ?`, keepSince.UnixMicro()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_meta (key, value) VALUES (?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaMailBlockedCursor, cursor)
		return err
	})
}

// MailBlockedFor returns uid's newest limit attempts, newest first, and how many are kept.
func (s *Store) MailBlockedFor(ctx context.Context, uid, limit int) ([]MailBlocked, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM mail_blocked WHERE uid = ?`, uid).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at_us, address, port FROM mail_blocked WHERE uid = ?
		ORDER BY at_us DESC, id DESC LIMIT ?`, uid, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []MailBlocked{}
	for rows.Next() {
		r := MailBlocked{UID: uid}
		var at int64
		if err := rows.Scan(&at, &r.Address, &r.Port); err != nil {
			return nil, 0, err
		}
		r.At = time.UnixMicro(at).UTC()
		out = append(out, r)
	}
	return out, total, rows.Err()
}
