package ops

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// manualKeep is how many backups made by hand each vhost keeps; plans keep their own number.
const manualKeep = 7

// maxBackupError bounds the reason a failed backup records.
const maxBackupError = 300

// BackupLocationArgs are the arguments of backup.location: a new location, a new free-space
// floor in percent, both, or neither to read them.
type BackupLocationArgs struct {
	Path     string `json:"path,omitempty"`
	FloorPct *int   `json:"floor_pct,omitempty"`
}

// BackupLocationView is where backups go and the share of its filesystem they leave free.
type BackupLocationView struct {
	Location string `json:"location"`
	FloorPct int    `json:"floor_pct"`
}

// BackupRunArgs are the arguments of backup.run: a vhost, or "server" for the server backup.
type BackupRunArgs struct {
	VhostID string `json:"vhost_id"`
}

// BackupView is a finished backup: its folder below the location, and what it wrote.
type BackupView struct {
	VhostID  string `json:"vhost_id"`
	Location string `json:"location"`
	Folder   string `json:"folder"`
	Files    int    `json:"files"`
	Linked   int    `json:"linked"`
	Bytes    int64  `json:"bytes"`
}

// registerBackups adds the backup operations, which admins call from the panel and root from
// the CLI (§17.8).
func registerBackups(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "backup.location", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupLocationArgs](c)
		if err != nil {
			return nil, err
		}
		return backupLocation(ctx, store, h, args)
	}})
	r.Register(agent.Op{Name: "backup.run", Class: agent.ClassAdmin, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupRunArgs](c)
		if err != nil {
			return nil, err
		}
		if args.VhostID == ServerBackupDir {
			return BackupServer(ctx, store, h, 0, manualKeep)
		}
		return BackupVhost(ctx, store, h, args.VhostID, 0, manualKeep, BackupContents{Files: true, Databases: true})
	}})
	registerBackupPlans(r, store, h)
	registerBackupStatus(r, store, h)
	registerBackupRestore(r, store, h)
	registerRestoreAccounts(r, store, h)
	registerExport(r, store, h)
	registerImport(r, store, h)
}

func backupLocation(ctx context.Context, store *state.Store, h *Host, args BackupLocationArgs) (any, error) {
	if f := args.FloorPct; f != nil && (*f < 0 || *f > state.MaxBackupFloor) {
		return nil, api.Errorf(api.CodeInvalidArgument, "the free-space floor is 0 to %d %%", state.MaxBackupFloor)
	}
	if loc := args.Path; loc != "" {
		root, err := h.FS.PrepareBackupLocation(loc)
		if err != nil {
			return nil, locationErr(h, loc, err)
		}
		_ = root.Close()
		if err := store.SetBackupLocation(ctx, loc); err != nil {
			return nil, err
		}
	}
	if args.FloorPct != nil {
		if err := store.SetBackupFloor(ctx, *args.FloorPct); err != nil {
			return nil, err
		}
	}
	s, err := store.GetBackupSettings(ctx)
	if err != nil {
		return nil, err
	}
	return BackupLocationView{Location: s.Location, FloorPct: s.FloorPct}, nil
}

func locationErr(h *Host, loc string, err error) error {
	if errors.Is(err, validate.ErrInvalid) {
		return invalidArg(err)
	}
	return h.applyFailed("preparing backup location "+loc, err)
}

// diskSpace returns the bytes available to root and the size of the filesystem holding p.
func (h *Host) diskSpace(p string) (avail, size uint64, err error) {
	if h.DiskSpace != nil {
		return h.DiskSpace(p)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return 0, 0, err
	}
	if st.Bsize <= 0 {
		return 0, 0, fmt.Errorf("statfs of %s reports a block size of %d", p, st.Bsize)
	}
	bs := uint64(st.Bsize)
	return st.Bavail * bs, st.Blocks * bs, nil
}

// BackupContents choose what a backup holds: the vhost's files, its databases, or both.
type BackupContents struct {
	Files     bool
	Databases bool
}

// BackupVhost backs up one vhost into the backup location (§17.5), by plan planID or by hand
// when it is 0, then removes that plan's backups of the vhost beyond the newest keep. A failure
// removes the unfinished folder and records backup_failed for the vhost's owner and the admins.
func BackupVhost(ctx context.Context, store *state.Store, h *Host, vhostID string, planID int64, keep int, what BackupContents) (BackupView, error) {
	n, err := validate.VhostID(vhostID)
	if err != nil {
		return BackupView{}, invalidArg(err)
	}
	sv, err := store.GetVhost(ctx, n)
	if errors.Is(err, state.ErrNotFound) {
		return BackupView{}, api.Errorf(api.CodeNotFound, "vhost %s not found", vhostID)
	}
	if err != nil {
		return BackupView{}, err
	}
	if err := requireSite(sv); err != nil {
		return BackupView{}, err
	}
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		return BackupView{}, api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	release, err := markBusy(h, sv.ID)
	if err != nil {
		return BackupView{}, err
	}
	defer release()

	settings, err := store.GetBackupSettings(ctx)
	if err != nil {
		return BackupView{}, err
	}
	root, err := h.FS.PrepareBackupLocation(settings.Location)
	if err != nil {
		return BackupView{}, locationErr(h, settings.Location, err)
	}
	defer root.Close()
	if err := root.MkdirAll(sv.ID, 0o700); err != nil {
		return BackupView{}, h.applyFailed("creating the backup folder of "+sv.ID, err)
	}
	vroot, err := root.OpenRoot(sv.ID)
	if err != nil {
		return BackupView{}, err
	}
	defer vroot.Close()

	now := h.now()
	dir := now.UTC().Format("20060102-150405")
	b := state.Backup{VhostN: sv.N, PlanID: planID, Location: settings.Location, Folder: sv.ID + "/" + dir, StartedAt: now}
	id, err := store.StartBackup(ctx, b)
	if errors.Is(err, state.ErrConflict) {
		return BackupView{}, api.Errorf(api.CodeConflict, "a backup of %s started this second", sv.ID)
	}
	if err != nil {
		return BackupView{}, err
	}

	stats, err := writeVhostBackup(ctx, store, h, sv, vroot, dir, settings, what)
	switch {
	case errors.Is(err, transfer.ErrSpace):
		err = api.Errorf(api.CodeLimitExceeded, "%v", err)
	case errors.Is(err, transfer.ErrUnsafe):
		err = api.Errorf(api.CodeApplyFailed, "the files of %s: %v", sv.ID, err)
	}
	if err != nil {
		_ = vroot.RemoveAll(dir)
		msg := backupReason(err)
		if ferr := store.FinishBackup(ctx, id, state.BackupFailed, msg, state.BackupStats{}, h.now()); ferr != nil {
			h.logger().Error("recording a failed backup failed", "vhost", sv.ID, "err", ferr)
		}
		if _, eerr := store.AppendEvent(ctx, state.Event{Kind: state.EventBackupFailed, OwnerID: sv.OwnerID, VhostN: sv.N,
			Message: fmt.Sprintf("backup of %s failed: %s", sv.ID, msg)}); eerr != nil {
			h.logger().Error("recording backup_failed failed", "vhost", sv.ID, "err", eerr)
		}
		return BackupView{}, err
	}
	if err := store.FinishBackup(ctx, id, state.BackupOK, "", stats, h.now()); err != nil {
		return BackupView{}, err
	}
	if err := pruneBackups(ctx, store, h, sv.N, planID, keep); err != nil {
		h.logger().Error("removing old backups failed", "vhost", sv.ID, "err", err)
	}
	return BackupView{VhostID: sv.ID, Location: settings.Location, Folder: b.Folder, Files: stats.Files, Linked: stats.Linked, Bytes: stats.Bytes}, nil
}

// markBusy sets the mark database imports and exports share, so a backup never reads files or
// databases halfway through one.
func markBusy(h *Host, vhostID string) (func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dumping[vhostID] {
		return nil, api.Errorf(api.CodeConflict, "an import, export or backup of %s is running", vhostID)
	}
	if h.dumping == nil {
		h.dumping = map[string]bool{}
	}
	h.dumping[vhostID] = true
	return func() {
		h.mu.Lock()
		delete(h.dumping, vhostID)
		h.mu.Unlock()
	}, nil
}

func backupReason(err error) string {
	msg := err.Error()
	if e := api.AsError(err); e != nil {
		msg = e.Message
	}
	if r := []rune(msg); len(r) > maxBackupError {
		msg = string(r[:maxBackupError]) + "…"
	}
	return msg
}

// writeVhostBackup writes the files, database dumps, settings and, last, the manifest of one
// backup into dir below vroot, within the space the location's floor leaves.
func writeVhostBackup(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, vroot *os.Root, dir string,
	settings state.BackupSettings, what BackupContents) (state.BackupStats, error) {
	avail, size, err := h.diskSpace(h.FS.hostPath(settings.Location))
	if err != nil {
		return state.BackupStats{}, h.applyFailed("reading the free space of "+settings.Location, err)
	}
	if settings.FloorPct < 0 || settings.FloorPct > 100 {
		return state.BackupStats{}, fmt.Errorf("free-space floor %d %% is out of range", settings.FloorPct)
	}
	floor := size / 100 * uint64(settings.FloorPct)
	if avail <= floor {
		return state.BackupStats{}, fmt.Errorf("%w: %s has less than %d %% free", transfer.ErrSpace, settings.Location, settings.FloorPct)
	}
	budget := int64(min(avail-floor, math.MaxInt64))

	var snap transfer.SnapshotResult
	if what.Files {
		var prev *transfer.Previous
		if last, err := store.LatestBackup(ctx, sv.N, settings.Location); err == nil {
			lastDir := path.Base(last.Folder)
			if m, err := transfer.ReadManifest(vroot, lastDir); err == nil {
				prev = &transfer.Previous{Dir: lastDir, Files: m.Files}
			} else {
				h.logger().Warn("the previous backup cannot be linked to", "vhost", sv.ID, "folder", last.Folder, "err", err)
			}
		}
		if snap, err = snapshotFiles(ctx, store, h, sv, vroot, dir, prev, budget); err != nil {
			return state.BackupStats{}, err
		}
		budget -= snap.Bytes
	} else if err := vroot.Mkdir(dir, 0o700); err != nil {
		return state.BackupStats{}, err
	}

	var databases []string
	if what.Databases {
		if databases, err = store.ListDatabases(ctx, sv.N); err != nil {
			return state.BackupStats{}, err
		}
	}
	if len(databases) > 0 {
		if err := vroot.Mkdir(path.Join(dir, transfer.DBDir), 0o700); err != nil {
			return state.BackupStats{}, err
		}
	}
	for _, name := range databases {
		written, err := dumpForBackup(ctx, h, sv, vroot, path.Join(dir, transfer.DBDir, name+".sql.gz"), name, budget)
		if err != nil {
			return state.BackupStats{}, err
		}
		budget -= written
		snap.Bytes += written
	}

	vs, err := store.VhostSettings(ctx, sv.N)
	if err != nil {
		return state.BackupStats{}, err
	}
	body, err := json.Marshal(vs)
	if err != nil {
		return state.BackupStats{}, err
	}
	if err := vroot.WriteFile(path.Join(dir, transfer.SettingsName), body, 0o600); err != nil {
		return state.BackupStats{}, err
	}

	host, _ := os.Hostname()
	m := transfer.Manifest{Kind: transfer.KindFull, VhostN: sv.N, VhostID: sv.ID, Created: h.now().UTC(), Host: host,
		Version: h.Version, Files: snap.Entries, Databases: databases}
	if err := transfer.WriteManifest(vroot, dir, m); err != nil {
		return state.BackupStats{}, err
	}
	return state.BackupStats{Files: snap.Files, Linked: snap.Linked, Bytes: snap.Bytes}, nil
}

// snapshotFiles streams the vhost's public and private folders from the helper, running as the
// vhost's user, into dir.
func snapshotFiles(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, vroot *os.Root, dir string, prev *transfer.Previous, budget int64) (transfer.SnapshotResult, error) {
	argv, err := helperArgv(ctx, store, sv, "tar", "-dir", BaseWWW+"/"+sv.ID, "-include", strings.Join(transfer.Roots, ","))
	if err != nil {
		return transfer.SnapshotResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := h.Run.Run(ctx, argv, system.Opts{Stdout: pw})
		_ = pw.CloseWithError(err)
		done <- err
	}()
	lim := transfer.DefaultLimits
	lim.MaxWrite = budget
	snap, serr := transfer.Snapshot(pr, vroot, dir, prev, lim)
	if serr == nil {
		// Let the helper write what follows the end of the archive; more than this fails it.
		_, _ = io.CopyN(io.Discard, pr, 1<<20)
	} else {
		cancel()
	}
	_ = pr.CloseWithError(serr)
	rerr := <-done
	if serr != nil {
		if rerr != nil {
			h.logger().Warn("the backup helper stopped", "vhost", sv.ID, "err", rerr)
		}
		return snap, serr
	}
	if rerr != nil {
		return snap, h.applyFailed("reading the files of "+sv.ID, rerr)
	}
	return snap, nil
}

// errBudget reports a dump that would pass the space the location's floor leaves.
var errBudget = fmt.Errorf("%w: a database dump would pass the free-space floor", transfer.ErrSpace)

// budgetWriter fails with err, or errBudget when err is nil, once more than left bytes are
// written.
type budgetWriter struct {
	w    io.Writer
	left int64
	n    int64
	over bool
	err  error
}

func (b *budgetWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > b.left {
		b.over = true
		if b.err != nil {
			return 0, b.err
		}
		return 0, errBudget
	}
	n, err := b.w.Write(p)
	b.left -= int64(n)
	b.n += int64(n)
	return n, err
}

// dumpForBackup dumps one database as the vhost's user, as db.export does, gzipped into file.
func dumpForBackup(ctx context.Context, h *Host, sv state.Vhost, vroot *os.Root, file, name string, budget int64) (int64, error) {
	out, err := vroot.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	bw := &budgetWriter{w: out, left: budget}
	gz := gzip.NewWriter(bw)
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	argv := asVhost(sv, mariadbDumpBin, "--single-transaction", "--quick", "--routines", "--triggers", name)
	if _, err := h.Run.Run(ctx, argv, system.Opts{Stdout: gz}); err != nil {
		if bw.over {
			return 0, errBudget
		}
		return 0, dumpFailed(h, "dumping "+name, err)
	}
	if err := gz.Close(); err != nil {
		if bw.over {
			return 0, errBudget
		}
		return 0, err
	}
	return bw.n, out.Close()
}

// pruneBackups removes the backups of vhost n by plan planID beyond the newest keep. The newest
// is never removed, and a backup in a location no longer reachable keeps its record.
func pruneBackups(ctx context.Context, store *state.Store, h *Host, n int, planID int64, keep int) error {
	kept, err := store.KeptBackups(ctx, n, planID)
	if err != nil || len(kept) <= max(keep, 1) {
		return err
	}
	var errs []error
	for _, b := range kept[max(keep, 1):] {
		root, err := h.FS.PrepareBackupLocation(b.Location)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.Location, err))
			continue
		}
		err = root.RemoveAll(b.Folder)
		_ = root.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := store.DeleteBackupRecord(ctx, b.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
