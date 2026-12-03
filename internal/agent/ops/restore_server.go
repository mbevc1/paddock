package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// Where restore-server puts the two databases back.
const (
	stateDBSource = "/var/lib/paddock/agent/state.db"
	maxServerJSON = 64 << 20
)

// ownerPattern is a user or group as a server backup records it: a name, or "#" and a number.
var ownerPattern = regexp.MustCompile(`^([a-z_][a-z0-9_.-]{0,31}\$?|#[0-9]{1,10})$`)

// RestoreServerOptions are what restore-server needs. It runs as root while the agent is
// stopped, so it works on the host directly and reaches the agent through Call only once it
// has started it again.
type RestoreServerOptions struct {
	// Dir is the server backup folder, an absolute path on the host.
	Dir string
	FS  *HostFS
	Run system.Runner
	Now func() time.Time
	// LookupUser and LookupGroup return a name's ID on this host.
	LookupUser  func(name string) (int, error)
	LookupGroup func(name string) (int, error)
	// Call runs an agent operation as root, waiting for the agent's socket.
	Call func(ctx context.Context, op string, in, out any) error
	// Out receives a line per step.
	Out io.Writer
}

// RestoredServer is what restore-server did: the paths it replaced, each kept beside itself with
// the Kept suffix, and the accounts it put back.
type RestoredServer struct {
	Replaced []string
	Kept     string
	Accounts RestoredAccounts
}

// restoreTarget is one thing restore-server puts back: name in the backup, dest on the host.
type restoreTarget struct {
	name, dest string
	sidecars   []string
}

// RestoreServer puts a server backup back on this server (§17.6) and brings Paddock up on it.
// It repairs a server whose vhosts still exist on the host: a backup naming an active or
// suspended vhost whose Linux user is missing is refused, since nothing here recreates vhosts.
// Every path it replaces is kept beside itself, and a failure before the agent restarts puts
// them back.
func RestoreServer(ctx context.Context, o RestoreServerOptions) (RestoredServer, error) {
	var out RestoredServer
	if !filepath.IsAbs(o.Dir) || filepath.Clean(o.Dir) != o.Dir {
		return out, fmt.Errorf("%w: give the backup folder as a clean absolute path", validate.ErrInvalid)
	}
	if err := o.FS.noLinksIn(o.Dir, false); err != nil {
		return out, err
	}
	broot, err := os.OpenRoot(o.FS.hostPath(o.Dir))
	if err != nil {
		return out, err
	}
	defer broot.Close()

	m, err := readServerManifest(broot)
	if err != nil {
		return out, err
	}
	accounts, err := readServerAccounts(broot)
	if err != nil {
		return out, err
	}
	if err := checkVhostUsers(ctx, o, filepath.Join(o.FS.hostPath(o.Dir), stateDBName)); err != nil {
		return out, err
	}
	targets := []restoreTarget{{name: stateDBName, dest: stateDBSource, sidecars: []string{"-wal", "-shm"}}}
	if m.WebDB {
		targets = append(targets, restoreTarget{name: webDBName, dest: webDBSource, sidecars: []string{"-wal", "-shm"}})
	}
	for _, it := range m.Items {
		targets = append(targets, restoreTarget{name: it.Name, dest: knownItem(it.Name)})
	}
	owners, err := resolveOwners(o, m.Entries)
	if err != nil {
		return out, err
	}

	out.Kept = ".before-restore-" + o.Now().UTC().Format("20060102-150405")
	step := func(format string, args ...any) { _, _ = fmt.Fprintf(o.Out, format+"\n", args...) }
	systemctl := func(args ...string) error {
		_, err := o.Run.Run(ctx, append([]string{"/usr/bin/systemctl"}, args...), system.Opts{})
		return err
	}

	step("Stopping paddock-web and paddock-agent.")
	if err := systemctl("stop", "paddock-web.service", "paddock-agent.service"); err != nil {
		return out, fmt.Errorf("stopping Paddock: %w", err)
	}
	var done []restoreTarget
	undo := func(cause error) (RestoredServer, error) {
		for _, t := range slices.Backward(done) {
			if err := putBack(o.FS, t, out.Kept); err != nil {
				step("Putting %s back failed: %v; it is kept as %s%s.", t.dest, err, t.dest, out.Kept)
			}
		}
		if err := systemctl("start", "paddock-agent.service", "paddock-web.service"); err != nil {
			step("Starting Paddock again failed: %v.", err)
		}
		return RestoredServer{}, cause
	}
	for _, t := range targets {
		step("Restoring %s.", t.dest)
		if err := moveAside(o.FS, t, out.Kept); err != nil {
			return undo(fmt.Errorf("moving %s aside: %w", t.dest, err))
		}
		done = append(done, t)
		if err := writeBack(o, broot, t, owners); err != nil {
			return undo(fmt.Errorf("restoring %s: %w", t.dest, err))
		}
		if _, err := o.Run.Run(ctx, []string{restorecon, "-RF", t.dest}, system.Opts{}); err != nil {
			return undo(fmt.Errorf("relabelling %s: %w", t.dest, err))
		}
		out.Replaced = append(out.Replaced, t.dest)
	}

	step("Starting paddock-agent.")
	if err := systemctl("start", "paddock-agent.service"); err != nil {
		return undo(fmt.Errorf("starting the agent: %w", err))
	}
	step("Putting back %d SFTP and %d DB password hashes.", len(accounts.SFTP), len(accounts.MariaDB))
	if err := o.Call(ctx, "backup.restore-accounts", accounts, &out.Accounts); err != nil {
		return out, fmt.Errorf("restoring passwords: %w", err)
	}
	step("Reconciling.")
	var rec ReconcileResult
	if err := o.Call(ctx, "reconcile.run", struct{}{}, &rec); err != nil {
		return out, fmt.Errorf("reconciling: %w", err)
	}
	step("Reloading the front Apache and starting paddock-web.")
	if err := systemctl("reload", "httpd.service"); err != nil {
		return out, fmt.Errorf("reloading the front Apache: %w", err)
	}
	if err := systemctl("start", "paddock-web.service"); err != nil {
		return out, fmt.Errorf("starting the web process: %w", err)
	}
	return out, nil
}

func knownItem(name string) string {
	for _, it := range serverItems {
		if it.Name == name {
			return it.Source
		}
	}
	return ""
}

// readServerManifest reads server.json as untrusted input: only items this version knows, and
// entries that stay below the backup folder with plain owners and permission bits.
func readServerManifest(broot *os.Root) (ServerManifest, error) {
	var m ServerManifest
	if err := readJSON(broot, ServerManifestName, &m); err != nil {
		return m, err
	}
	if m.Format != transfer.ManifestFormat {
		return m, fmt.Errorf("%w: server backup format %d", transfer.ErrUnsafe, m.Format)
	}
	names := map[string]bool{stateDBName: true}
	if m.WebDB {
		names[webDBName] = true
	}
	for _, it := range m.Items {
		if knownItem(it.Name) == "" {
			return m, fmt.Errorf("%w: unknown item %q", transfer.ErrUnsafe, it.Name)
		}
		names[it.Name] = true
	}
	for _, e := range m.Entries {
		first, _, _ := strings.Cut(e.Path, "/")
		if path.Clean(e.Path) != e.Path || strings.HasPrefix(e.Path, "/") || slices.Contains(strings.Split(e.Path, "/"), "..") || !names[first] {
			return m, fmt.Errorf("%w: entry %q", transfer.ErrUnsafe, e.Path)
		}
		if !ownerPattern.MatchString(e.User) || !ownerPattern.MatchString(e.Group) || e.Mode > 0o777 {
			return m, fmt.Errorf("%w: owner or mode of %q", transfer.ErrUnsafe, e.Path)
		}
	}
	return m, nil
}

func readServerAccounts(broot *os.Root) (Accounts, error) {
	var a Accounts
	err := readJSON(broot, accountsDB, &a)
	return a, err
}

func readJSON(broot *os.Root, name string, v any) error {
	f, err := broot.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, maxServerJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: reading %s: %w", transfer.ErrUnsafe, name, err)
	}
	return nil
}

// checkVhostUsers refuses a backup whose state.db names an active or suspended vhost whose Linux
// user this host lacks.
func checkVhostUsers(ctx context.Context, o RestoreServerOptions, stateCopy string) error {
	db, err := sql.Open("sqlite", "file:"+stateCopy+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT id FROM vhosts WHERE status IN ('active', 'suspended') ORDER BY n`)
	if err != nil {
		return fmt.Errorf("reading the backup's state.db: %w", err)
	}
	defer rows.Close()
	var missing []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if _, err := validate.VhostID(id); err != nil {
			return fmt.Errorf("%w: the backup's state.db names vhost %q", transfer.ErrUnsafe, id)
		}
		if _, err := o.LookupUser(id); err != nil {
			missing = append(missing, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: this server has no Linux user for %s; restore-server repairs a server whose vhosts still exist, "+
			"and a new server gets its vhosts back from their own backups", validate.ErrInvalid, strings.Join(missing, ", "))
	}
	return nil
}

// ownerIDs are an entry's owner and group on this host and its mode, which links do not have.
type ownerIDs struct {
	uid, gid int
	mode     fs.FileMode
}

// resolveOwners turns each entry's owner and group into this host's IDs before anything stops,
// so an unknown name fails the restore while Paddock still runs.
func resolveOwners(o RestoreServerOptions, entries []ServerEntry) (map[string]ownerIDs, error) {
	id := func(name string, lookup func(string) (int, error)) (int, error) {
		if n, ok := strings.CutPrefix(name, "#"); ok {
			return strconv.Atoi(n)
		}
		return lookup(name)
	}
	out := map[string]ownerIDs{}
	for _, e := range entries {
		uid, err := id(e.User, o.LookupUser)
		if err != nil {
			return nil, fmt.Errorf("%w: user %s of %s is not on this server", validate.ErrInvalid, e.User, e.Path)
		}
		gid, err := id(e.Group, o.LookupGroup)
		if err != nil {
			return nil, fmt.Errorf("%w: group %s of %s is not on this server", validate.ErrInvalid, e.Group, e.Path)
		}
		out[e.Path] = ownerIDs{uid: uid, gid: gid, mode: fs.FileMode(e.Mode)}
	}
	return out, nil
}

// moveAside renames t.dest and its sidecars with the kept suffix; a path that does not exist is
// left alone.
func moveAside(f *HostFS, t restoreTarget, kept string) error {
	dest := f.hostPath(t.dest)
	for _, suffix := range append([]string{""}, t.sidecars...) {
		if err := os.Rename(dest+suffix, dest+suffix+kept); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// writeBack copies t.name from the backup to t.dest and gives every path the owner, group and
// mode the manifest records; a path it does not record fails the restore.
func writeBack(o RestoreServerOptions, broot *os.Root, t restoreTarget, owners map[string]ownerIDs) error {
	dest := o.FS.hostPath(t.dest)
	// The parent belongs to the installed system; a repair does not guess its owner or mode.
	parent, err := os.OpenRoot(filepath.Dir(dest))
	if err != nil {
		return err
	}
	defer parent.Close()
	base := filepath.Base(dest)
	if _, _, err := copyTree(filepath.Join(broot.Name(), t.name), parent, base); err != nil {
		return err
	}
	chown := o.FS.Chown
	if chown == nil {
		chown = func(r *os.Root, name string, uid, gid int) error { return r.Lchown(name, uid, gid) }
	}
	return fs.WalkDir(parent.FS(), base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := t.name + strings.TrimPrefix(p, base)
		ids, ok := owners[rel]
		if !ok {
			return fmt.Errorf("%w: the manifest has no owner for %s", transfer.ErrUnsafe, rel)
		}
		if err := chown(parent, p, ids.uid, ids.gid); err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		// After chown, which clears setuid and setgid bits.
		return parent.Chmod(p, ids.mode)
	})
}

// putBack removes what writeBack wrote for t, which moveAside cleared the way for, and moves the
// kept copies back.
func putBack(f *HostFS, t restoreTarget, kept string) error {
	dest := f.hostPath(t.dest)
	var errs []error
	for _, suffix := range append([]string{""}, t.sidecars...) {
		if err := os.RemoveAll(dest + suffix); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(dest+suffix+kept, dest+suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
