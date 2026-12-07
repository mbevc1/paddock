package ops

import (
	"context"
	"os"
	"strconv"
	"strings"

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
	return append(argv, "-dir", BaseWWW+"/"+libraryBase, "-roots", lib.folder), nil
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
	return state.BackupStats{Files: snap.Files, Linked: snap.Linked, Bytes: snap.Bytes}, nil
}
