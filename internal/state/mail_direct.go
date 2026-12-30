package state

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// MailCounter is the firewall's count of UID's connections to a mail port since its rules were
// loaded.
type MailCounter struct {
	UID, Port int
	Count     int64
}

// MailDirect is how many connections a vhost made to a mail port, today and in all kept days.
type MailDirect struct {
	Port         int
	Today, Total int64
}

// AddMailDirect adds what counters, every counter the firewall has, grew by since the last read
// to now's day, and drops days before keepSince.
func (s *Store) AddMailDirect(ctx context.Context, counters []MailCounter, now, keepSince time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		grown := make([]int64, len(counters))
		for i, c := range counters {
			var seen int64
			err := tx.QueryRowContext(ctx, `SELECT counter FROM mail_direct_seen WHERE uid = ? AND port = ?`, c.UID, c.Port).Scan(&seen)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			grown[i] = c.Count - seen
			if c.Count < seen {
				grown[i] = c.Count
			}
		}
		// A counter that is gone was reset, so what it read last no longer counts.
		if _, err := tx.ExecContext(ctx, `DELETE FROM mail_direct_seen`); err != nil {
			return err
		}
		for i, c := range counters {
			if _, err := tx.ExecContext(ctx, `INSERT INTO mail_direct_seen (uid, port, counter) VALUES (?, ?, ?)`, c.UID, c.Port, c.Count); err != nil {
				return err
			}
			if grown[i] == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mail_direct (uid, day, port, connections) VALUES (?, ?, ?, ?)
				ON CONFLICT (uid, day, port) DO UPDATE SET connections = connections + excluded.connections`,
				c.UID, now.UTC().Format(time.DateOnly), c.Port, grown[i]); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM mail_direct WHERE day < ?`, keepSince.UTC().Format(time.DateOnly))
		return err
	})
}

// MailDirectFor returns uid's connections per mail port that has any, lowest port first.
func (s *Store) MailDirectFor(ctx context.Context, uid int, now time.Time) ([]MailDirect, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT port, sum(CASE WHEN day = ? THEN connections ELSE 0 END), sum(connections)
		FROM mail_direct WHERE uid = ? GROUP BY port ORDER BY port`, now.UTC().Format(time.DateOnly), uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailDirect
	for rows.Next() {
		var d MailDirect
		if err := rows.Scan(&d.Port, &d.Today, &d.Total); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
