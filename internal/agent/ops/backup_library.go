package ops

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// libraryItemPrefix starts the backup item name of an owner's library, library-o<owner>,
// whose backups lie below <location>/o<owner>/ (§19.4).
const libraryItemPrefix = "library-"

// libraryItemName returns the backup item name of an owner's library.
func libraryItemName(ownerID int64) (string, error) {
	account, _, err := validate.OwnerAccount(ownerID)
	return libraryItemPrefix + account, err
}

// parseLibraryItem returns the owner whose library item name names, and false for any other
// name.
func parseLibraryItem(name string) (int64, bool) {
	account, ok := strings.CutPrefix(name, libraryItemPrefix)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(account, "o"), 10, 64)
	if err != nil {
		return 0, false
	}
	if want, err := libraryItemName(id); err != nil || want != name {
		return 0, false
	}
	return id, true
}

// LibraryItemName returns the backup item name of an owner's library, library-o<owner>.
func LibraryItemName(ownerID int64) (string, error) { return libraryItemName(ownerID) }

// LibraryItemOwner returns the owner whose library item name names, and false for any other
// name.
func LibraryItemOwner(name string) (int64, bool) { return parseLibraryItem(name) }

// CheckBackupItem refuses a name that is not a vhost ID, library-o<owner> or "server".
func CheckBackupItem(name string) error {
	if _, ok := parseLibraryItem(name); ok || name == ServerBackupDir {
		return nil
	}
	_, err := validate.VhostID(name)
	return err
}

// isLibraryFolder reports the name of a library's backup folder, its owner account.
func isLibraryFolder(name string) bool {
	_, ok := parseLibraryItem(libraryItemPrefix + name)
	return ok
}

// libraryHelperArgv runs paddock transfer with args as the owner account in the library's
// sandbox and the owner's slice, at low priority, with BaseWWW/lib as its folder.
func libraryHelperArgv(lib library, args ...string) ([]string, error) {
	props, err := render.LibrarySandboxProperties(lib.ownerID)
	if err != nil {
		return nil, err
	}
	argv := []string{systemdRun, "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
		"--uid=" + lib.account, "--gid=" + lib.account, "--nice=10",
		"--property=IOSchedulingClass=idle", "--property=RuntimeMaxSec=" + strconv.Itoa(int(dumpTimeout.Seconds()))}
	for _, p := range props {
		argv = append(argv, "--property="+p)
	}
	argv = append(append(argv, "--", paddockBin, "transfer"), args...)
	return append(argv, "-dir", BaseWWW+"/"+libraryBase, "-roots", lib.folder, "-transfer", lib.transfer), nil
}

// BackupLibrary backs up an owner's library by plan planID, or by hand when it is 0, then
// removes that plan's backups of it beyond the newest keep. The files are read by the owner
// account, as an export of the library reads them, so the account must exist.
func BackupLibrary(ctx context.Context, store *state.Store, h *Host, ownerID int64, planID int64, keep int) (BackupView, error) {
	lib, err := libraryFor(ctx, store, nil, ownerID)
	if err != nil {
		return BackupView{}, err
	}
	if _, err := store.GetOwnerAccount(ctx, ownerID); err != nil {
		return BackupView{}, api.Errorf(api.CodeConflict, "the library of owner %d is read as its SFTP account, which does not exist", ownerID)
	}
	label, err := libraryItemName(ownerID)
	if err != nil {
		return BackupView{}, err
	}
	release, err := markBusy(h, lib.busyKey())
	if err != nil {
		return BackupView{}, err
	}
	defer release()
	return runBackupJob(ctx, store, h, backupJob{
		name: lib.folder, label: label, item: state.LibraryItem(ownerID), ownerID: ownerID, files: true, planID: planID, keep: keep,
		write: func(root *os.Root, dir string, prev *transfer.Previous, budget int64) (state.BackupStats, error) {
			return writeLibraryBackup(ctx, h, lib, root, dir, prev, budget)
		},
	})
}

// writeLibraryBackup writes the library's files and, last, the manifest into dir below root.
func writeLibraryBackup(ctx context.Context, h *Host, lib library, root *os.Root, dir string, prev *transfer.Previous, budget int64) (state.BackupStats, error) {
	argv, err := libraryHelperArgv(lib, "tar", "-include", lib.folder)
	if err != nil {
		return state.BackupStats{}, err
	}
	roots := []string{lib.folder}
	snap, err := snapshotFiles(ctx, h, argv, lib.folder, root, dir, roots, prev, budget)
	if err != nil {
		return state.BackupStats{}, err
	}
	host, _ := os.Hostname()
	m := transfer.Manifest{Kind: transfer.KindFull, Library: lib.folder, Created: h.now().UTC(), Host: host,
		Version: h.Version, Files: snap.Entries}
	if err := transfer.WriteManifest(root, dir, m); err != nil {
		return state.BackupStats{}, err
	}
	return state.BackupStats{Files: snap.Files, Linked: snap.Linked, Bytes: snap.Bytes, Size: filesSize(snap.Entries)}, nil
}

// LibraryBackupArgs name a backup of an owner's library by its folder (YYYYMMDD-HHMMSS).
type LibraryBackupArgs struct {
	OwnerID int64  `json:"owner_id"`
	Backup  string `json:"backup"`
}

// registerLibraryBackups adds owner.library.restore and owner.library.backup.download. Owners
// use them on their own library, admins and root on any.
func registerLibraryBackups(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.library.restore", Class: agent.ClassOwner, Collab: agent.CollabNo, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LibraryBackupArgs](c)
		if err != nil {
			return nil, err
		}
		return restoreLibrary(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.library.backup.download", Class: agent.ClassOwner, Collab: agent.CollabNo, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LibraryBackupArgs](c)
		if err != nil {
			return nil, err
		}
		return downloadLibraryBackup(ctx, store, h, c.Actor, args)
	}})
}

// openLibraryBackup opens a finished backup of lib, with openBackup's checks.
func openLibraryBackup(ctx context.Context, store *state.Store, h *Host, lib library, name string) (*os.Root, error) {
	root, _, err := openBackupOf(ctx, store, h, state.LibraryItem(lib.ownerID), lib.folder, name, func(m transfer.Manifest) bool {
		return m.Library == lib.folder
	})
	return root, err
}

// streamToLibrary runs the library helper with a tar stream that write produces as its stdin.
func streamToLibrary(ctx context.Context, h *Host, lib library, what string, write func(io.Writer) error, args ...string) (transfer.Result, error) {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := write(pw)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	res, err := runLibraryHelperIn(ctx, h, lib, what, pr, args...)
	// The helper may stop reading early; closing the reader lets the writer finish.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	if werr := <-done; err == nil && werr != nil && !errors.Is(werr, io.ErrClosedPipe) {
		err = h.applyFailed(what, werr)
	}
	return res, err
}

// restoreLibrary replaces the library's contents with a backup's. The library folder stays
// where it is, since vhosts and the owner's jail mount it and its disk quota project is its own.
func restoreLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args LibraryBackupArgs) (any, error) {
	lib, release, err := beginLibraryTransfer(ctx, store, h, actor, args.OwnerID)
	if err != nil {
		return nil, err
	}
	defer release()
	root, err := openLibraryBackup(ctx, store, h, lib, args.Backup)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files, err := root.OpenRoot(transfer.FilesDir)
	if err == nil {
		defer files.Close()
		var fi os.FileInfo
		if fi, err = files.Lstat(lib.folder); err == nil && !fi.IsDir() {
			err = fs.ErrNotExist
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, api.Errorf(api.CodeInvalidArgument, "backup %s holds no library", args.Backup)
	}
	if err != nil {
		return nil, backupErr(h, args.Backup, err)
	}
	limits, err := store.GetLimits(ctx, lib.ownerID)
	if err != nil {
		return nil, err
	}
	res, err := streamToLibrary(ctx, h, lib, "restoring the library from backup "+args.Backup,
		func(w io.Writer) error {
			_, err := transfer.WriteTarIn(files, []string{lib.folder}, []string{lib.folder}, w)
			return err
		},
		"extract", "-archive", "-", "-target", lib.folder, "-replace", "-in-place", "-unwrap",
		"-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10))
	if err != nil {
		return nil, err
	}
	if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+libraryBase+"/"+lib.folder); err != nil {
		return nil, h.applyFailed("labeling the library", err)
	}
	return BackupRestoreResult{Backup: args.Backup, Folders: []string{libraryBase}, Result: res}, nil
}

// downloadLibraryBackup copies a backup of the library into its transfer folder as one
// .tar.gz, written by the owner account, for the owner to fetch over SFTP.
func downloadLibraryBackup(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args LibraryBackupArgs) (any, error) {
	lib, release, err := beginLibraryTransfer(ctx, store, h, actor, args.OwnerID)
	if err != nil {
		return nil, err
	}
	defer release()
	root, err := openLibraryBackup(ctx, store, h, lib, args.Backup)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	limits, err := store.GetLimits(ctx, lib.ownerID)
	if err != nil {
		return nil, err
	}
	file := "backup-" + args.Backup + ".tar.gz"
	res, err := streamToLibrary(ctx, h, lib, "copying backup "+args.Backup,
		func(w io.Writer) error {
			_, err := transfer.WriteBackupTar(root, w)
			return err
		},
		"save", "-out", lib.transfer+"/"+file, "-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10))
	if err != nil {
		return nil, err
	}
	return TransferResult{File: file, Result: res}, nil
}
