package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// What backup.restore puts back: a folder, both, or one database.
const (
	RestorePublic  = "public"
	RestorePrivate = "private"
	RestoreAll     = "all"
)

// BackupRestoreArgs restore one backup of a vhost, named by its folder (YYYYMMDD-HHMMSS):
// Files picks the folders, or Database one of the vhost's databases; exactly one of the two.
type BackupRestoreArgs struct {
	VhostID  string `json:"vhost_id"`
	Backup   string `json:"backup"`
	Files    string `json:"files,omitempty"`
	Database string `json:"database,omitempty"`
}

// BackupRestoreResult is what a restore put back.
type BackupRestoreResult struct {
	Backup   string   `json:"backup"`
	Folders  []string `json:"folders,omitempty"`
	Database string   `json:"database,omitempty"`
	transfer.Result
}

// BackupDownloadArgs name the backup backup.download copies into the transfer directory.
type BackupDownloadArgs struct {
	VhostID string `json:"vhost_id"`
	Backup  string `json:"backup"`
}

var backupFolderPattern = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}$`)

// registerBackupRestore adds backup.restore and backup.download (§17.6). Owners use them on
// their own vhosts, admins and root on any.
func registerBackupRestore(r *agent.Registry, store *state.Store, h *Host) {
	registerVhostBackups(r, store, h)
	registerLibraryBackups(r, store, h)
	r.Register(agent.Op{Name: "backup.restore", Class: agent.ClassOwner, Collab: agent.CollabSite, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupRestoreArgs](c)
		if err != nil {
			return nil, err
		}
		switch {
		case args.Files != "" && args.Database != "", args.Files == "" && args.Database == "":
			return nil, api.Errorf(api.CodeInvalidArgument, "restore files or one database")
		case args.Database != "":
			return restoreDatabase(ctx, store, h, c.Actor, args)
		}
		return restoreFiles(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "backup.download", Class: agent.ClassOwner, Collab: agent.CollabSite, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupDownloadArgs](c)
		if err != nil {
			return nil, err
		}
		return downloadBackup(ctx, store, h, c.Actor, args)
	}})
}

// openBackup opens a finished backup of sv, named by its folder, after checking that state.db
// records it, that no part of its path is a link, and that its manifest names this vhost. The
// manifest's checks keep every path it lists inside the vhost's folders.
func openBackup(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, name string) (*os.Root, transfer.Manifest, error) {
	return openBackupOf(ctx, store, h, state.VhostItem(sv.N), sv.ID, name, func(m transfer.Manifest) bool {
		return m.VhostID == sv.ID && m.VhostN == sv.N && m.Library == ""
	})
}

// openBackupOf opens a finished backup of item, whose folders lie below folder, as openBackup
// does; mine reports whether a manifest is the item's.
func openBackupOf(ctx context.Context, store *state.Store, h *Host, item state.BackupItem, folder, name string,
	mine func(transfer.Manifest) bool) (*os.Root, transfer.Manifest, error) {
	if !backupFolderPattern.MatchString(name) {
		return nil, transfer.Manifest{}, api.Errorf(api.CodeInvalidArgument, "backup %q: give its folder name, such as 20261204-030000", name)
	}
	list, err := store.ListBackups(ctx, item)
	if err != nil {
		return nil, transfer.Manifest{}, err
	}
	i := slices.IndexFunc(list, func(b state.Backup) bool { return b.Folder == folder+"/"+name && b.Result == state.BackupOK })
	if i < 0 {
		return nil, transfer.Manifest{}, api.Errorf(api.CodeNotFound, "backup %s of %s not found", name, folder)
	}
	dir := path.Join(list[i].Location, folder, name)
	if err := h.FS.noLinksIn(dir, false); err != nil {
		return nil, transfer.Manifest{}, backupErr(h, name, err)
	}
	root, err := os.OpenRoot(h.FS.hostPath(dir))
	if err != nil {
		return nil, transfer.Manifest{}, backupErr(h, name, err)
	}
	m, err := transfer.ReadManifest(root, ".")
	if err == nil && (!mine(m) || m.Kind != transfer.KindFull) {
		err = fmt.Errorf("%w: its manifest is not of %s, or is a %s backup", transfer.ErrUnsafe, folder, m.Kind)
	}
	if err != nil {
		_ = root.Close()
		return nil, transfer.Manifest{}, backupErr(h, name, err)
	}
	return root, m, nil
}

func backupErr(h *Host, name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return api.Errorf(api.CodeNotFound, "backup %s is gone from the backup location", name)
	}
	if errors.Is(err, transfer.ErrUnsafe) || errors.Is(err, validate.ErrInvalid) {
		return api.Errorf(api.CodeInvalidArgument, "backup %s cannot be restored: %v", name, err)
	}
	return h.applyFailed("opening backup "+name, err)
}

// streamTo runs the helper with a tar stream that write produces as its stdin.
func streamTo(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, what string, write func(io.Writer) error, args ...string) (transfer.Result, error) {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := write(pw)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	res, err := runHelperIn(ctx, store, h, sv, what, pr, args...)
	// The helper may stop reading early; closing the reader lets the writer finish.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	if werr := <-done; err == nil && werr != nil && !errors.Is(werr, io.ErrClosedPipe) {
		err = h.applyFailed(what, werr)
	}
	return res, err
}

func restoreFiles(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args BackupRestoreArgs) (any, error) {
	folders := map[string][]string{RestorePublic: {"public"}, RestorePrivate: {"private"}, RestoreAll: {"public", "private"}}[args.Files]
	if folders == nil {
		return nil, api.Errorf(api.CodeInvalidArgument, "files must be %s, %s or %s", RestorePublic, RestorePrivate, RestoreAll)
	}
	sv, release, err := beginFileTransfer(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer release()
	if sv.IsRedirect() && args.Files != RestorePrivate {
		return nil, api.Errorf(api.CodeInvalidArgument, "redirect %s has only a private folder to restore", sv.ID)
	}
	root, _, err := openBackup(ctx, store, h, sv, args.Backup)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files, err := root.OpenRoot(transfer.FilesDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, api.Errorf(api.CodeInvalidArgument, "backup %s holds no files", args.Backup)
	}
	if err != nil {
		return nil, backupErr(h, args.Backup, err)
	}
	defer files.Close()
	for _, f := range folders {
		if fi, err := files.Lstat(f); err != nil || !fi.IsDir() {
			return nil, api.Errorf(api.CodeInvalidArgument, "backup %s holds no %s folder", args.Backup, f)
		}
	}
	out, err := restoreTree(ctx, store, h, sv, files, folders, "backup "+args.Backup)
	if err != nil {
		return nil, err
	}
	out.Backup = args.Backup
	return out, nil
}

// restoreTree replaces each of folders in the vhost with its copy below files, from what.
func restoreTree(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, files *os.Root, folders []string, what string) (BackupRestoreResult, error) {
	if err := h.FS.EnsureTransferDir(BaseWWW, sv.ID, sv.UID); err != nil {
		return BackupRestoreResult{}, h.applyFailed("creating the "+TransferDir+" directory", err)
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return BackupRestoreResult{}, err
	}
	var out BackupRestoreResult
	for i, f := range folders {
		res, err := streamTo(ctx, store, h, sv, "restoring "+f+" from "+what,
			func(w io.Writer) error {
				_, err := transfer.WriteTar(files, []string{f}, w)
				return err
			},
			// f is public or private, whose parent is not the vhost user's to write.
			"extract", "-dir", BaseWWW+"/"+sv.ID, "-archive", "-", "-target", f, "-replace", "-in-place", "-unwrap",
			"-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10))
		if err != nil {
			if i > 0 {
				return BackupRestoreResult{}, api.Errorf(api.CodeApplyFailed, "%s was restored, but %s was not: %v", folders[0], f, err)
			}
			return BackupRestoreResult{}, err
		}
		if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+sv.ID+"/"+f); err != nil {
			return BackupRestoreResult{}, h.applyFailed("labeling "+f, err)
		}
		out.Folders = append(out.Folders, f)
		out.Files, out.Dirs, out.Links, out.Bytes = out.Files+res.Files, out.Dirs+res.Dirs, out.Links+res.Links, out.Bytes+res.Bytes
	}
	return out, nil
}

func restoreDatabase(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args BackupRestoreArgs) (any, error) {
	suffix, ok := strings.CutPrefix(args.Database, args.VhostID+"_")
	if _, err := validate.DatabaseName(args.VhostID, suffix); err != nil || !ok {
		return nil, api.Errorf(api.CodeInvalidArgument, "database %q is not one of %s's", args.Database, args.VhostID)
	}
	sv, done, err := beginDump(ctx, store, h, actor, args.VhostID, args.Database)
	if err != nil {
		return nil, err
	}
	defer done()
	if q, err := store.GetQuotaState(ctx, sv.OwnerID); err != nil {
		return nil, err
	} else if q.Enforced {
		return nil, api.Errorf(api.CodeLimitExceeded, "%v", state.ErrDiskLimit)
	}
	root, m, err := openBackup(ctx, store, h, sv, args.Backup)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := loadDumpFrom(ctx, h, sv, root, m, args.Database, args.Database, "", "backup "+args.Backup); err != nil {
		return nil, err
	}
	return BackupRestoreResult{Backup: args.Backup, Database: args.Database}, nil
}

// loadDumpFrom replaces database with the dump of source in the backup layout below root, from
// what. With fromID, the dump's identifiers naming that vhost are renamed to sv's.
func loadDumpFrom(ctx context.Context, h *Host, sv state.Vhost, root *os.Root, m transfer.Manifest, source, database, fromID, what string) error {
	dump := path.Join(transfer.DBDir, source+".sql.gz")
	fi, err := root.Lstat(dump)
	if !slices.Contains(m.Databases, source) || err != nil || !fi.Mode().IsRegular() {
		return api.Errorf(api.CodeNotFound, "%s holds no dump of %s", what, source)
	}
	f, err := root.Open(dump)
	if err != nil {
		return h.applyFailed("opening "+dump+" of "+what, err)
	}
	defer f.Close()
	in, closeIn, err := dumpReader(f, dump)
	if err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%s: %s: %v", what, dump, err)
	}
	defer closeIn()
	if fromID != "" {
		if in, err = mariadb.Renumber(in, fromID, sv.ID); err != nil {
			return err
		}
	}
	return loadDump(ctx, h, sv, database, in, true, "restoring "+database+" from "+what)
}

func downloadBackup(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args BackupDownloadArgs) (any, error) {
	sv, release, err := beginFileTransfer(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer release()
	root, _, err := openBackup(ctx, store, h, sv, args.Backup)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := h.FS.EnsureTransferDir(BaseWWW, sv.ID, sv.UID); err != nil {
		return nil, h.applyFailed("creating the "+TransferDir+" directory", err)
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return nil, err
	}
	file := "backup-" + args.Backup + ".tar.gz"
	res, err := streamTo(ctx, store, h, sv, "copying backup "+args.Backup,
		func(w io.Writer) error {
			_, err := transfer.WriteBackupTar(root, w)
			return err
		},
		"save", "-dir", BaseWWW+"/"+sv.ID, "-out", TransferDir+"/"+file,
		"-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10))
	if err != nil {
		return nil, err
	}
	return TransferResult{File: file, Result: res}, nil
}

// BackupCoverView is an enabled plan that backs a vhost up.
type BackupCoverView struct {
	Name      string `json:"name"`
	Schedule  string `json:"schedule"`
	Keep      int    `json:"keep"`
	Files     bool   `json:"files"`
	Databases bool   `json:"databases"`
}

// VhostBackupView is a finished backup of a vhost: its folder name, the plan that made it
// (empty by hand), whether it holds files, and the databases it holds dumps of. Size is zero
// for backups made before it was recorded.
type VhostBackupView struct {
	Name       string    `json:"name"`
	Plan       string    `json:"plan,omitempty"`
	FinishedAt time.Time `json:"finished_at"`
	Files      bool      `json:"files"`
	Bytes      int64     `json:"bytes"`
	Size       int64     `json:"size,omitempty"`
	Databases  []string  `json:"databases"`
}

// VhostBackupsView is what backup.vhost returns for the vhost page.
type VhostBackupsView struct {
	Plans   []BackupCoverView `json:"plans"`
	Backups []VhostBackupView `json:"backups"`
}

func registerVhostBackups(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "backup.vhost", Class: agent.ClassOwner, Collab: agent.CollabSite, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadFiles(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return vhostBackups(ctx, store, h, sv)
	}})
}

func vhostBackups(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) (VhostBackupsView, error) {
	v := VhostBackupsView{Plans: []BackupCoverView{}, Backups: []VhostBackupView{}}
	plans, err := store.ListBackupPlans(ctx)
	if err != nil {
		return v, err
	}
	names := map[int64]string{}
	for _, p := range plans {
		names[p.ID] = p.Name
		if !p.Enabled {
			continue
		}
		vhosts, err := store.PlanVhosts(ctx, p)
		if err != nil {
			return v, err
		}
		if slices.ContainsFunc(vhosts, func(x state.Vhost) bool { return x.N == sv.N }) {
			v.Plans = append(v.Plans, BackupCoverView{Name: p.Name, Schedule: p.Schedule, Keep: p.Keep, Files: p.Files, Databases: p.Databases})
		}
	}
	list, err := store.ListBackups(ctx, state.VhostItem(sv.N))
	if err != nil {
		return v, err
	}
	for _, b := range list {
		if b.Result != state.BackupOK {
			continue
		}
		name := path.Base(b.Folder)
		vb := VhostBackupView{Name: name, Plan: names[b.PlanID], FinishedAt: b.FinishedAt, Files: b.Files > 0, Bytes: b.Bytes,
			Size: b.Size, Databases: h.backupDumps(b.Location, sv.ID, name)}
		if b.PlanID != 0 && vb.Plan == "" {
			vb.Plan = "a removed plan"
		}
		v.Backups = append(v.Backups, vb)
	}
	return v, nil
}

// backupDumps lists the databases a backup holds dumps of, or none when its folder cannot be
// read.
func (h *Host) backupDumps(location, vhostID, name string) []string {
	out := []string{}
	dir := path.Join(location, vhostID, name)
	if err := h.FS.noLinksIn(dir, false); err != nil {
		return out
	}
	root, err := os.OpenRoot(h.FS.hostPath(dir))
	if err != nil {
		return out
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), transfer.DBDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if db, ok := strings.CutSuffix(e.Name(), ".sql.gz"); ok && e.Type().IsRegular() {
			out = append(out, db)
		}
	}
	return out
}
