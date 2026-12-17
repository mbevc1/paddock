package mailgw

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

const schema = `
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    queued_at  TEXT NOT NULL,
    site       TEXT NOT NULL,
    owner_id   INTEGER NOT NULL,
    script     TEXT NOT NULL DEFAULT '',
    sender     TEXT NOT NULL,
    recipients TEXT NOT NULL,
    size       INTEGER NOT NULL,
    message_id TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'failed')),
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_try   TEXT NOT NULL,
    done_at    TEXT,
    reason     TEXT NOT NULL DEFAULT '',
    data       BLOB
);
CREATE INDEX IF NOT EXISTS messages_due ON messages (status, next_try);
CREATE INDEX IF NOT EXISTS messages_sent ON messages (owner_id, status, done_at);
`

// Store is the gateway's queue and log. A message's body is kept only while it waits.
type Store struct{ db *sql.DB }

// Queued is a message waiting to be sent.
type Queued struct {
	ID         int64
	Site       string
	OwnerID    int64
	From       string
	Recipients []string
	Data       []byte
	Attempts   int
	QueuedAt   time.Time
}

// OpenStore opens or creates the database at path with mode 0600.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- path comes from the gateway's flags.
	if err != nil {
		return nil, fmt.Errorf("open mail database: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("open mail database: %w", err)
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("open mail database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create mail database: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Enqueue queues a checked message from a site, due at once, and returns its ID.
func (s *Store) Enqueue(ctx context.Context, site Site, m Message, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO messages (queued_at, site, owner_id, script, sender, recipients, size,
		message_id, status, next_try, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)`,
		ts(now), site.ID, site.OwnerID, m.Script, m.From, strings.Join(m.Recipients, ","), len(m.Data), m.MessageID, ts(now), m.Data)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// QueuedFor counts a site's messages still waiting.
func (s *Store) QueuedFor(ctx context.Context, site string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM messages WHERE site = ? AND status = 'queued'`, site).Scan(&n)
	return n, err
}

// Due returns up to n waiting messages whose next try is not after now, oldest first.
func (s *Store) Due(ctx context.Context, now time.Time, n int) ([]Queued, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, site, owner_id, sender, recipients, data, attempts, queued_at
		FROM messages WHERE status = 'queued' AND next_try <= ? ORDER BY id LIMIT ?`, ts(now), n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Queued
	for rows.Next() {
		var q Queued
		var rcpt, queued string
		if err := rows.Scan(&q.ID, &q.Site, &q.OwnerID, &q.From, &rcpt, &q.Data, &q.Attempts, &queued); err != nil {
			return nil, err
		}
		q.Recipients = strings.Split(rcpt, ",")
		if q.QueuedAt, err = time.Parse(time.RFC3339Nano, queued); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// Sent marks a message delivered to the relay and drops its body.
func (s *Store) Sent(ctx context.Context, id int64, now time.Time) error {
	return s.finish(ctx, id, "sent", "", now)
}

// Failed marks a message given up on, with the reason, and drops its body.
func (s *Store) Failed(ctx context.Context, id int64, reason string, now time.Time) error {
	return s.finish(ctx, id, "failed", reason, now)
}

func (s *Store) finish(ctx context.Context, id int64, status, reason string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET status = ?, reason = ?, done_at = ?, data = NULL,
		attempts = attempts + 1 WHERE id = ? AND status = 'queued'`, status, reason, ts(now), id)
	return one(res, err, id)
}

// Retry records a failed attempt and when to try again.
func (s *Store) Retry(ctx context.Context, id int64, next time.Time, reason string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET attempts = attempts + 1, next_try = ?, reason = ?
		WHERE id = ? AND status = 'queued'`, ts(next), reason, id)
	return one(res, err, id)
}

// Defer moves a waiting message's next try without counting an attempt, as when its owner is
// over a limit.
func (s *Store) Defer(ctx context.Context, id int64, next time.Time, reason string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET next_try = ?, reason = ? WHERE id = ? AND status = 'queued'`,
		ts(next), reason, id)
	return one(res, err, id)
}

// SentSince counts an owner's messages sent at or after since.
func (s *Store) SentSince(ctx context.Context, ownerID int64, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM messages WHERE owner_id = ? AND status = 'sent' AND done_at >= ?`,
		ownerID, ts(since)).Scan(&n)
	return n, err
}

// Prune deletes the log of messages finished before t.
func (s *Store) Prune(ctx context.Context, t time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM messages WHERE status != 'queued' AND done_at < ?`, ts(t))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func one(res sql.Result, err error, id int64) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("message " + fmt.Sprint(id) + " is not waiting")
	}
	return nil
}
