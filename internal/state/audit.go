package state

import (
	"context"
	"database/sql/driver"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// SQLite's lower() folds ASCII letters only, so the audit search folds text with Go's rules.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("paddock_lower", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		switch v := args[0].(type) {
		case string:
			return strings.ToLower(v), nil
		case []byte:
			return strings.ToLower(string(v)), nil
		}
		return args[0], nil
	})
}

// AuditEntry records one agent operation. Actor and Args are JSON without secrets.
type AuditEntry struct {
	ID     int64
	Time   time.Time
	Actor  string
	Op     string
	Args   string
	Result string
}

// AppendAudit adds an entry stamped with the current time.
func (s *Store) AppendAudit(ctx context.Context, actor, op, args, result string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO audit (time, actor, op, args, result) VALUES (?, ?, ?, ?, ?)`,
		s.timestamp(), actor, op, args, result)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// AuditFilter narrows the audit log. The zero filter matches every entry.
type AuditFilter struct {
	// Text matches entries whose operation, arguments or result contain it, ignoring case, or
	// contain ASCII, its IDNA ASCII form, when set.
	Text, ASCII string
	// UserID matches entries made for that panel user.
	UserID int64
	// Root matches entries made by root without a panel user, such as the CLI.
	Root bool
	// Result is AuditOK, AuditFailed, or "" for either.
	Result string
}

// Audit results a filter can ask for. A job's entry counts as ok when the job finished ok.
const (
	AuditOK     = "ok"
	AuditFailed = "failed"
)

const auditWhere = `(? = 0 OR id < ?)
	AND (? = '' OR instr(paddock_lower(op || char(10) || args || char(10) || result), ?) > 0
		OR (? <> '' AND instr(paddock_lower(op || char(10) || args || char(10) || result), ?) > 0))
	AND (? = 0 OR json_extract(actor, '$.user_id') = ?)
	AND (? = 0 OR (json_extract(actor, '$.caller_uid') = 0 AND json_extract(actor, '$.user_id') IS NULL))
	AND (? = '' OR (result = 'ok' OR result GLOB 'job *: ok') = (? = 'ok'))`

func (f AuditFilter) args(beforeID int64) []any {
	text, ascii := strings.ToLower(f.Text), strings.ToLower(f.ASCII)
	return []any{beforeID, beforeID, text, text, ascii, ascii, f.UserID, f.UserID, f.Root, f.Result, f.Result}
}

// ListAudit returns up to limit entries older than beforeID, newest first; beforeID 0 starts
// at the newest entry.
func (s *Store) ListAudit(ctx context.Context, beforeID int64, offset, limit int) ([]AuditEntry, error) {
	return s.FindAudit(ctx, AuditFilter{}, beforeID, offset, limit)
}

// FindAudit returns ListAudit's page of the entries that match f.
func (s *Store) FindAudit(ctx context.Context, f AuditFilter, beforeID int64, offset, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, actor, op, args, result FROM audit WHERE `+auditWhere+`
		ORDER BY id DESC LIMIT ? OFFSET ?`, append(f.args(beforeID), limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts string
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.Op, &e.Args, &e.Result); err != nil {
			return nil, err
		}
		if e.Time, err = parseTime(ts); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountAudit returns the number of audit entries.
func (s *Store) CountAudit(ctx context.Context) (int, error) {
	return s.CountAuditMatching(ctx, AuditFilter{})
}

// CountAuditMatching returns the number of audit entries that match f.
func (s *Store) CountAuditMatching(ctx context.Context, f AuditFilter) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM audit WHERE `+auditWhere, f.args(0)...).Scan(&n)
	return n, err
}
