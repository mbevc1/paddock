package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// BackupSettings are where backups go and the share of that filesystem, in percent, they must
// leave free (§17.2).
type BackupSettings struct {
	Location string
	FloorPct int
}

// GetBackupSettings returns the backup settings.
func (s *Store) GetBackupSettings(ctx context.Context) (BackupSettings, error) {
	var b BackupSettings
	err := s.db.QueryRowContext(ctx, `SELECT location, floor_pct FROM backup_settings WHERE id = 1`).Scan(&b.Location, &b.FloorPct)
	return b, err
}

// SetBackupLocation records where new backups go; the caller has checked the path.
func (s *Store) SetBackupLocation(ctx context.Context, location string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE backup_settings SET location = ? WHERE id = 1`, location)
	return err
}

// MaxBackupFloor is the largest share of a filesystem backups may be told to leave free.
const MaxBackupFloor = 90

// SetBackupFloor records the share of the location's filesystem, in percent, backups leave free.
func (s *Store) SetBackupFloor(ctx context.Context, pct int) error {
	if pct < 0 || pct > MaxBackupFloor {
		return fmt.Errorf("%w: a free-space floor of %d %%", ErrConflict, pct)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE backup_settings SET floor_pct = ? WHERE id = 1`, pct)
	return err
}

// Backup results.
const (
	BackupRunning = "running"
	BackupOK      = "ok"
	BackupFailed  = "failed"
)

// Backup is one backup run: of vhost VhostN, or of the server when it is 0, by plan PlanID, or
// by hand when it is 0. Folder is relative to Location.
type Backup struct {
	ID         int64
	VhostN     int
	PlanID     int64
	Location   string
	Folder     string
	StartedAt  time.Time
	FinishedAt time.Time
	Result     string
	Error      string
	BackupStats
}

// BackupStats count what a backup wrote: files including hard-linked ones, the hard-linked
// files, and the bytes copied.
type BackupStats struct {
	Files  int
	Linked int
	Bytes  int64
}

const backupColumns = `id, vhost_n, plan_id, location, folder, started_at, finished_at, result, error, files, linked, bytes`

func scanBackup(row interface{ Scan(...any) error }) (Backup, error) {
	var b Backup
	var vhost, plan sql.NullInt64
	var started string
	var finished sql.NullString
	if err := row.Scan(&b.ID, &vhost, &plan, &b.Location, &b.Folder, &started, &finished, &b.Result, &b.Error,
		&b.Files, &b.Linked, &b.Bytes); err != nil {
		return Backup{}, err
	}
	b.VhostN, b.PlanID = int(vhost.Int64), plan.Int64
	var err error
	if b.StartedAt, err = parseTime(started); err != nil {
		return Backup{}, err
	}
	if finished.Valid {
		b.FinishedAt, err = parseTime(finished.String)
	}
	return b, err
}

// StartBackup records a running backup and returns its ID. A folder already recorded in the
// location fails with ErrConflict.
func (s *Store) StartBackup(ctx context.Context, b Backup) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO backups (vhost_n, plan_id, location, folder, started_at, result)
		VALUES (?, ?, ?, ?, ?, ?)`, nullInt(int64(b.VhostN)), nullInt(b.PlanID), b.Location, b.Folder,
		b.StartedAt.UTC().Format(time.RFC3339Nano), BackupRunning)
	if isConstraint(err) {
		return 0, fmt.Errorf("%w: backup folder %s", ErrConflict, b.Folder)
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishBackup records how backup id ended.
func (s *Store) FinishBackup(ctx context.Context, id int64, result, msg string, st BackupStats, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE backups SET result = ?, error = ?, files = ?, linked = ?, bytes = ?,
		finished_at = ? WHERE id = ?`, result, msg, st.Files, st.Linked, st.Bytes, at.UTC().Format(time.RFC3339Nano), id)
	return affectedOne(res, err, fmt.Sprintf("backup %d", id))
}

// LatestBackup returns vhost n's newest finished backup of files in location, which a new one
// links unchanged files to.
func (s *Store) LatestBackup(ctx context.Context, n int, location string) (Backup, error) {
	b, err := scanBackup(s.db.QueryRowContext(ctx, `SELECT `+backupColumns+` FROM backups
		WHERE vhost_n = ? AND location = ? AND result = ? AND files > 0 ORDER BY started_at DESC, id DESC LIMIT 1`,
		n, location, BackupOK))
	if errors.Is(err, sql.ErrNoRows) {
		return Backup{}, fmt.Errorf("%w: backup of vhost %d", ErrNotFound, n)
	}
	return b, err
}

// ListBackups returns vhost n's backups, or the server's when n is 0, newest first.
func (s *Store) ListBackups(ctx context.Context, n int) ([]Backup, error) {
	return s.backups(ctx, `SELECT `+backupColumns+` FROM backups WHERE vhost_n IS ? ORDER BY started_at DESC, id DESC`,
		nullInt(int64(n)))
}

// KeptBackups returns the finished backups of vhost n, or of the server when n is 0, by plan
// planID, or by hand when it is 0, newest first: the ones that plan's retention counts.
func (s *Store) KeptBackups(ctx context.Context, n int, planID int64) ([]Backup, error) {
	return s.backups(ctx, `SELECT `+backupColumns+` FROM backups WHERE vhost_n IS ? AND plan_id IS ? AND result = ?
		ORDER BY started_at DESC, id DESC`, nullInt(int64(n)), nullInt(planID), BackupOK)
}

func (s *Store) backups(ctx context.Context, query string, args ...any) ([]Backup, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Backup
	for rows.Next() {
		b, err := scanBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteBackupRecord forgets a backup whose folder is gone.
func (s *Store) DeleteBackupRecord(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM backups WHERE id = ?`, id)
	return affectedOne(res, err, fmt.Sprintf("backup %d", id))
}

// BackupTo writes a consistent copy of state.db to path, which must not exist, while the agent
// keeps using it.
func (s *Store) BackupTo(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// CopyDatabase writes a consistent copy of the SQLite database at src to dst, which must not
// exist, opening src read-only so a process using it, such as the web process with web.db, is
// not disturbed.
func CopyDatabase(ctx context.Context, src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `VACUUM INTO ?`, dst)
	return err
}

// Size returns state.db's size in bytes, which a copy of it needs.
func (s *Store) Size(ctx context.Context) (int64, error) {
	var pages, size int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size); err != nil {
		return 0, err
	}
	return pages * size, nil
}
