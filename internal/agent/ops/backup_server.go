package ops

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// ServerManifestName is the server backup's manifest, written last.
const ServerManifestName = "server.json"

// ServerItem is a file or folder the server backup copies (§17.4): Name below the backup folder,
// Source on the host.
type ServerItem struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// serverItems are what reconcile cannot rebuild, besides the two databases and the password
// hashes. mod_md keeps its store in one of two places depending on the build, so both are
// tried; only those present are copied.
var serverItems = []ServerItem{
	{Name: "web.env", Source: "/etc/paddock/web.env"},
	{Name: "web-acme", Source: "/var/lib/paddock/web/acme"},
	{Name: "pki-paddock", Source: "/etc/pki/paddock"},
	{Name: "md-etc", Source: "/etc/httpd/md"},
	{Name: "md-var", Source: "/var/lib/httpd/md"},
	{Name: "phpmyadmin-secret", Source: BasePMA + "/" + pmaSecret},
}

// Databases the server backup copies, by their name in the backup.
const (
	stateDBName = "state.db"
	webDBName   = "web.db"
	accountsDB  = "accounts.json"
	webDBSource = "/var/lib/paddock/web/web.db"
)

// ServerManifest describes a server backup: what it holds, where each item came from, and the
// owner, group and mode of every path in it, by name, so a restore sets them right on a host
// whose IDs differ.
type ServerManifest struct {
	Format  int           `json:"format"`
	Created string        `json:"created"`
	Host    string        `json:"host"`
	Version string        `json:"version"`
	Items   []ServerItem  `json:"items"`
	WebDB   bool          `json:"web_db"`
	Entries []ServerEntry `json:"entries"`
}

// ServerEntry is one path below the backup folder as its source had it. A user or group with
// no name on the host is "#" and its number. Links have no mode.
type ServerEntry struct {
	Path  string `json:"path"`
	User  string `json:"user"`
	Group string `json:"group"`
	Mode  uint32 `json:"mode,omitempty"`
}

// Accounts are the password hashes only the host holds: SFTP accounts' from /etc/shadow and
// vhosts' DB users' from MariaDB, by account name.
type Accounts struct {
	SFTP    map[string]string `json:"sftp"`
	MariaDB map[string]string `json:"mariadb"`
}

var (
	// mariadbHash is mysql_native_password's stored form.
	mariadbHash = regexp.MustCompile(`^\*[0-9A-F]{40}$`)
	// shadowHash is a crypt(3) hash of SHA-512 or yescrypt, which chpasswd -e accepts back.
	shadowHash = regexp.MustCompile(`^\$(6|y)\$[./A-Za-z0-9$=,]{8,200}$`)
)

// BackupServer backs up what makes this server Paddock (§17.4) into the backup location, by plan
// planID or by hand when it is 0, then removes that plan's server backups beyond the newest keep.
// A failure removes the unfinished folder and records backup_failed for the admins.
func BackupServer(ctx context.Context, store *state.Store, h *Host, planID int64, keep int) (BackupView, error) {
	release, err := markBusy(h, ServerBackupDir)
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
	if err := root.MkdirAll(ServerBackupDir, 0o700); err != nil {
		return BackupView{}, h.applyFailed("creating the server backup folder", err)
	}
	sroot, err := root.OpenRoot(ServerBackupDir)
	if err != nil {
		return BackupView{}, err
	}
	defer sroot.Close()

	now := h.now()
	dir := now.UTC().Format("20060102-150405")
	b := state.Backup{Item: state.ServerItem, PlanID: planID, Location: settings.Location, Folder: ServerBackupDir + "/" + dir, StartedAt: now}
	id, err := store.StartBackup(ctx, b)
	if errors.Is(err, state.ErrConflict) {
		return BackupView{}, api.Errorf(api.CodeConflict, "a server backup started this second")
	}
	if err != nil {
		return BackupView{}, err
	}
	full := filepath.Join(h.FS.hostPath(settings.Location), ServerBackupDir, dir)
	stats, err := writeServerBackup(ctx, store, h, sroot, dir, full, settings)
	if errors.Is(err, transfer.ErrSpace) {
		err = api.Errorf(api.CodeLimitExceeded, "%v", err)
	}
	if err != nil {
		_ = sroot.RemoveAll(dir)
		msg := backupReason(err)
		if ferr := store.FinishBackup(ctx, id, state.BackupFailed, msg, state.BackupStats{}, h.now()); ferr != nil {
			h.logger().Error("recording a failed backup failed", "item", ServerBackupDir, "err", ferr)
		}
		if _, eerr := store.AppendEvent(ctx, state.Event{Kind: state.EventBackupFailed, Message: "server backup failed: " + msg}); eerr != nil {
			h.logger().Error("recording backup_failed failed", "item", ServerBackupDir, "err", eerr)
		}
		return BackupView{}, err
	}
	if err := store.FinishBackup(ctx, id, state.BackupOK, "", stats, h.now()); err != nil {
		return BackupView{}, err
	}
	if err := pruneBackups(ctx, store, h, state.ServerItem, planID, keep); err != nil {
		h.logger().Error("removing old server backups failed", "err", err)
	}
	return BackupView{VhostID: ServerBackupDir, Location: settings.Location, Folder: b.Folder, Files: stats.Files, Bytes: stats.Bytes}, nil
}

// writeServerBackup copies the server's items into dir below sroot; full is dir's path on the
// host, which SQLite writes its copies to.
func writeServerBackup(ctx context.Context, store *state.Store, h *Host, sroot *os.Root, dir, full string, settings state.BackupSettings) (state.BackupStats, error) {
	if err := sroot.Mkdir(dir, 0o700); err != nil {
		return state.BackupStats{}, err
	}
	var need int64
	var items []ServerItem
	for _, it := range serverItems {
		size, err := treeSize(h.FS.hostPath(it.Source))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return state.BackupStats{}, h.applyFailed("reading "+it.Source, err)
		}
		need += size
		items = append(items, it)
	}
	webDB := h.FS.hostPath(webDBSource)
	webInfo, statErr := os.Stat(webDB)
	hasWebDB := statErr == nil
	if hasWebDB {
		need += webInfo.Size()
	}
	stateSize, err := store.Size(ctx)
	if err != nil {
		return state.BackupStats{}, err
	}
	need += stateSize
	avail, size, err := h.diskSpace(h.FS.hostPath(settings.Location))
	if err != nil {
		return state.BackupStats{}, h.applyFailed("reading the free space of "+settings.Location, err)
	}
	floor := size / 100 * uint64(max(settings.FloorPct, 0))
	if avail <= floor || uint64(max(need, 0)) > avail-floor {
		return state.BackupStats{}, fmt.Errorf("%w: the server backup needs %d MB more than %s can give above its %d %% floor",
			transfer.ErrSpace, need>>20, settings.Location, settings.FloorPct)
	}

	names, err := h.FS.idNames()
	if err != nil {
		return state.BackupStats{}, h.applyFailed("reading the host's users and groups", err)
	}
	var entries []ServerEntry
	if err := store.BackupTo(ctx, filepath.Join(full, stateDBName)); err != nil {
		return state.BackupStats{}, h.applyFailed("copying state.db", err)
	}
	entries = append(entries, ServerEntry{Path: stateDBName, User: "root", Group: "root", Mode: 0o600})
	if hasWebDB {
		if err := state.CopyDatabase(ctx, webDB, filepath.Join(full, webDBName)); err != nil {
			return state.BackupStats{}, h.applyFailed("copying web.db", err)
		}
		e, err := names.entry(webDB, webDBName)
		if err != nil {
			return state.BackupStats{}, err
		}
		entries = append(entries, e)
	}
	stats := state.BackupStats{}
	for _, name := range []string{stateDBName, webDBName} {
		if fi, err := sroot.Stat(path.Join(dir, name)); err == nil {
			if err := sroot.Chmod(path.Join(dir, name), 0o600); err != nil {
				return state.BackupStats{}, err
			}
			stats.Files++
			stats.Bytes += fi.Size()
		}
	}
	for _, it := range items {
		n, written, err := copyTree(h.FS.hostPath(it.Source), sroot, path.Join(dir, it.Name))
		if err != nil {
			return state.BackupStats{}, h.applyFailed("copying "+it.Source, err)
		}
		stats.Files += n
		stats.Bytes += written
		itemEntries, err := names.walk(h.FS.hostPath(it.Source), it.Name)
		if err != nil {
			return state.BackupStats{}, h.applyFailed("reading the owners of "+it.Source, err)
		}
		entries = append(entries, itemEntries...)
	}

	accounts, err := readAccounts(ctx, store, h)
	if err != nil {
		return state.BackupStats{}, err
	}
	body, err := json.Marshal(accounts)
	if err != nil {
		return state.BackupStats{}, err
	}
	if err := sroot.WriteFile(path.Join(dir, accountsDB), body, 0o600); err != nil {
		return state.BackupStats{}, err
	}

	host, _ := os.Hostname()
	m := ServerManifest{Format: transfer.ManifestFormat, Created: h.now().UTC().Format("2006-01-02T15:04:05Z"), Host: host,
		Version: h.Version, Items: items, WebDB: hasWebDB, Entries: entries}
	if body, err = json.Marshal(m); err != nil {
		return state.BackupStats{}, err
	}
	tmp := path.Join(dir, ServerManifestName+".tmp")
	if err := sroot.WriteFile(tmp, body, 0o600); err != nil {
		return state.BackupStats{}, err
	}
	// A server backup copies everything, so it holds what it wrote.
	stats.Size = stats.Bytes
	return stats, sroot.Rename(tmp, path.Join(dir, ServerManifestName))
}

// treeSize returns the bytes of the regular files at or below p.
func treeSize(p string) (int64, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() {
		return fi.Size(), nil
	}
	var total int64
	err = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			total += info.Size()
		}
		return nil
	})
	return total, err
}

// copyTree copies a file, or a folder with its files, folders and links, from the host path src
// to name below dst, keeping modes but not owners; restore-server sets each item's owner. It
// returns the files copied and their bytes.
func copyTree(src string, dst *os.Root, name string) (int, int64, error) {
	fi, err := os.Lstat(src)
	if err != nil {
		return 0, 0, err
	}
	if !fi.IsDir() {
		if !fi.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("%s is not a file or folder", src)
		}
		n, err := copyFile(os.DirFS(filepath.Dir(src)), filepath.Base(src), dst, name, fi.Mode().Perm())
		return 1, n, err
	}
	sroot, err := os.OpenRoot(src)
	if err != nil {
		return 0, 0, err
	}
	defer sroot.Close()
	files, bytes := 0, int64(0)
	err = fs.WalkDir(sroot.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := path.Join(name, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return dst.MkdirAll(target, info.Mode().Perm()|0o700)
		case d.Type()&fs.ModeSymlink != 0:
			link, err := sroot.Readlink(p)
			if err != nil {
				return err
			}
			return dst.Symlink(link, target)
		case d.Type().IsRegular():
			n, err := copyFile(sroot.FS(), p, dst, target, info.Mode().Perm())
			files++
			bytes += n
			return err
		}
		return nil
	})
	return files, bytes, err
}

func copyFile(src fs.FS, name string, dst *os.Root, target string, mode fs.FileMode) (int64, error) {
	in, err := src.Open(name)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode&0o777)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// readAccounts reads the password hashes of the SFTP accounts in state.db from /etc/shadow, and
// those of vhosts' DB users from MariaDB. Accounts without a usable hash, such as locked ones,
// are left out.
func readAccounts(ctx context.Context, store *state.Store, h *Host) (Accounts, error) {
	a := Accounts{SFTP: map[string]string{}, MariaDB: map[string]string{}}
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return Accounts{}, err
	}
	wanted := map[string]bool{}
	for _, v := range vhosts {
		acc, err := store.AccessAccountOf(ctx, v.N)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return Accounts{}, err
		}
		wanted[acc.Name] = true
	}
	if len(wanted) > 0 {
		f, err := os.Open(h.FS.hostPath("/etc/shadow"))
		if err != nil {
			return Accounts{}, h.applyFailed("reading /etc/shadow", err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.SplitN(sc.Text(), ":", 3)
			if len(fields) >= 2 && wanted[fields[0]] && shadowHash.MatchString(fields[1]) {
				a.SFTP[fields[0]] = fields[1]
			}
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil {
			return Accounts{}, h.applyFailed("reading /etc/shadow", err)
		}
	}

	rows, err := h.db().Query(ctx, `SELECT User, JSON_VALUE(Priv, '$.authentication_string') FROM mysql.global_priv
WHERE Host = 'localhost' AND User REGEXP '^v[0-9]{5}(_[a-z0-9]{1,8})?$';`+"\n")
	if err != nil {
		return Accounts{}, h.applyFailed("reading the vhosts' DB users", err)
	}
	for _, r := range rows {
		if len(r) != 2 {
			continue
		}
		if _, err := validate.VhostID(strings.SplitN(r[0], "_", 2)[0]); err == nil && mariadbHash.MatchString(r[1]) {
			a.MariaDB[r[0]] = r[1]
		}
	}
	return a, nil
}

// hostIDs names the host's users and groups by number.
type hostIDs struct {
	users, groups map[uint32]string
}

// idNames reads /etc/passwd and /etc/group.
func (f *HostFS) idNames() (hostIDs, error) {
	ids := hostIDs{users: map[uint32]string{}, groups: map[uint32]string{}}
	for file, into := range map[string]map[uint32]string{"/etc/passwd": ids.users, "/etc/group": ids.groups} {
		b, err := os.ReadFile(f.hostPath(file))
		if err != nil {
			return hostIDs{}, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) < 3 {
				continue
			}
			id, err := strconv.ParseUint(fields[2], 10, 32)
			if err != nil {
				continue
			}
			if _, seen := into[uint32(id)]; !seen {
				into[uint32(id)] = fields[0]
			}
		}
	}
	return ids, nil
}

func (ids hostIDs) name(m map[uint32]string, id uint32) string {
	if n, ok := m[id]; ok {
		return n
	}
	return "#" + strconv.FormatUint(uint64(id), 10)
}

// entry records the owner, group and mode of the host path src as name in the backup.
func (ids hostIDs) entry(src, name string) (ServerEntry, error) {
	fi, err := os.Lstat(src)
	if err != nil {
		return ServerEntry{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ServerEntry{}, fmt.Errorf("%s has no owner", src)
	}
	e := ServerEntry{Path: name, User: ids.name(ids.users, st.Uid), Group: ids.name(ids.groups, st.Gid)}
	if fi.Mode()&fs.ModeSymlink == 0 {
		e.Mode = uint32(fi.Mode().Perm())
	}
	return e, nil
}

// walk records src and, for a folder, everything below it, as name and the paths below name.
func (ids hostIDs) walk(src, name string) ([]ServerEntry, error) {
	var out []ServerEntry
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		e, err := ids.entry(p, path.Join(name, filepath.ToSlash(rel)))
		if err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}
