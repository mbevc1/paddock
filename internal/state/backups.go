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

// BackupItem is what a backup holds: vhost VhostN, the library of owner OwnerID, or the
// server when both are 0.
type BackupItem struct {
	VhostN  int
	OwnerID int64
}

// LibraryItem is the backup item of an owner's library.
func LibraryItem(ownerID int64) BackupItem { return BackupItem{OwnerID: ownerID} }

// VhostItem is the backup item of vhost n.
func VhostItem(n int) BackupItem { return BackupItem{VhostN: n} }

// ServerItem is the backup item of the server.
var ServerItem = BackupItem{}

func (i BackupItem) args() []any { return []any{nullInt(int64(i.VhostN)), nullInt(i.OwnerID)} }

// Backup is one backup run of Item by plan PlanID, or by hand when it is 0. Folder is relative
// to Location.
type Backup struct {
	ID         int64
	Item       BackupItem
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
// files, and the bytes copied. Size is what it holds, hard-linked files included.
type BackupStats struct {
	Files  int
	Linked int
	Bytes  int64
	Size   int64
}

const backupColumns = `id, vhost_n, owner_id, plan_id, location, folder, started_at, finished_at, result, error, files,
	linked, bytes, size`

// itemIs selects the backups of one item.
const itemIs = `vhost_n IS ? AND owner_id IS ?`

func scanBackup(row interface{ Scan(...any) error }) (Backup, error) {
	var b Backup
	var vhost, owner, plan sql.NullInt64
	var started string
	var finished sql.NullString
	if err := row.Scan(&b.ID, &vhost, &owner, &plan, &b.Location, &b.Folder, &started, &finished, &b.Result, &b.Error,
		&b.Files, &b.Linked, &b.Bytes, &b.Size); err != nil {
		return Backup{}, err
	}
	b.Item, b.PlanID = BackupItem{VhostN: int(vhost.Int64), OwnerID: owner.Int64}, plan.Int64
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
	if b.Item.VhostN != 0 && b.Item.OwnerID != 0 {
		return 0, fmt.Errorf("%w: a backup of both a vhost and a library", ErrConflict)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO backups (vhost_n, owner_id, plan_id, location, folder, started_at, result)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, nullInt(int64(b.Item.VhostN)), nullInt(b.Item.OwnerID), nullInt(b.PlanID), b.Location, b.Folder,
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
		size = ?, finished_at = ? WHERE id = ?`, result, msg, st.Files, st.Linked, st.Bytes, st.Size, at.UTC().Format(time.RFC3339Nano), id)
	return affectedOne(res, err, fmt.Sprintf("backup %d", id))
}

// LatestBackup returns item's newest finished backup of files in location, which a new one
// links unchanged files to.
func (s *Store) LatestBackup(ctx context.Context, item BackupItem, location string) (Backup, error) {
	b, err := scanBackup(s.db.QueryRowContext(ctx, `SELECT `+backupColumns+` FROM backups
		WHERE `+itemIs+` AND location = ? AND result = ? AND files > 0 ORDER BY started_at DESC, id DESC LIMIT 1`,
		append(item.args(), location, BackupOK)...))
	if errors.Is(err, sql.ErrNoRows) {
		return Backup{}, fmt.Errorf("%w: backup of %+v", ErrNotFound, item)
	}
	return b, err
}

// ListBackups returns item's backups, newest first.
func (s *Store) ListBackups(ctx context.Context, item BackupItem) ([]Backup, error) {
	return s.backups(ctx, `SELECT `+backupColumns+` FROM backups WHERE `+itemIs+` ORDER BY started_at DESC, id DESC`,
		item.args()...)
}

// KeptBackups returns item's finished backups by plan planID, or by hand when it is 0, newest
// first: the ones that plan's retention counts.
func (s *Store) KeptBackups(ctx context.Context, item BackupItem, planID int64) ([]Backup, error) {
	return s.backups(ctx, `SELECT `+backupColumns+` FROM backups WHERE `+itemIs+` AND plan_id IS ? AND result = ?
		ORDER BY started_at DESC, id DESC`, append(item.args(), nullInt(planID), BackupOK)...)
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
