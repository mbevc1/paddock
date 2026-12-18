package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const (
	shopHash = "$6$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuv"
	dbHash   = "*0123456789ABCDEF0123456789ABCDEF01234567"
)

// serverEnv is an active vhost with an SFTP account, the files a server backup copies, and a
// MariaDB that reports one vhost user's password hash.
func serverEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	if err := e.store.CreateAccessAccount(ctx, 1, "shop"); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"etc/paddock/web.env":                  "PADDOCK_ACME_EMAIL=ops@example.com\n",
		"var/lib/paddock/web/acme/panel.crt":   "CERT",
		"etc/pki/paddock/v00001.key":           "KEY",
		"etc/httpd/md/accounts/ACME/acct.json": "{}",
		"var/lib/paddock/phpmyadmin/secret":    "0123abcd\n",
		"etc/shadow": "root:$6$rootsalt$xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:19000:0:99999:7:::\n" +
			"shop:" + shopHash + ":19000:0:99999:7:::\nlocked:!:19000::::::\n",
	} {
		p := filepath.Join(e.root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	ids := fmt.Sprintf("tester:x:%d:%d::/:/sbin/nologin\n", os.Getuid(), os.Getgid())
	groups := fmt.Sprintf("testers:x:%d:\n", os.Getgid())
	for name, body := range map[string]string{"etc/passwd": ids, "etc/group": groups} {
		if err := os.WriteFile(filepath.Join(e.root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(e.root, "etc/pki/paddock/v00001.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	web, err := sql.Open("sqlite", filepath.Join(e.root, "var/lib/paddock/web/web.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := web.ExecContext(ctx, `CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('alice')`); err != nil {
		t.Fatal(err)
	}
	_ = web.Close()
	e.run.On("/usr/bin/mariadb").Return(system.Result{Stdout: []byte("v00001\t" + dbHash + "\nv00001_ro\tNULL\nv00001_x\tnot-a-hash\n")}, nil)
	return e
}

func runServerBackup(t *testing.T, e *env) (BackupView, error) {
	t.Helper()
	var v BackupView
	err := e.client(0).Await(context.Background(), "backup.run", nil, "", BackupRunArgs{VhostID: ServerBackupDir}, &v)
	return v, err
}

func TestServerBackup(t *testing.T) {
	ctx := context.Background()
	e := serverEnv(t)
	v, err := runServerBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	if v.VhostID != "server" || v.Folder != "server/20261117-120000" || v.Files != 7 {
		t.Errorf("backup = %+v", v)
	}
	dir := filepath.Join(e.root, "var/backups/paddock", v.Folder)
	for name, want := range map[string]string{
		"web.env":                        "PADDOCK_ACME_EMAIL=ops@example.com\n",
		"web-acme/panel.crt":             "CERT",
		"pki-paddock/v00001.key":         "KEY",
		"md-etc/accounts/ACME/acct.json": "{}",
		"phpmyadmin-secret":              "0123abcd\n",
	} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "pki-paddock/v00001.key")); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode = %v", fi)
	}

	copied, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "web.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var name string
	if err := copied.QueryRowContext(ctx, `SELECT name FROM users`).Scan(&name); err != nil || name != "alice" {
		t.Errorf("web.db copy = %q, %v", name, err)
	}
	_ = copied.Close()
	stateCopy, err := state.Open(ctx, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if vs, err := stateCopy.ListVhosts(ctx, 0); err != nil || len(vs) != 1 || vs[0].ID != "v00001" {
		t.Errorf("state.db copy holds %+v, %v", vs, err)
	}
	_ = stateCopy.Close()
	for _, db := range []string{"state.db", "web.db", "accounts.json", "server.json"} {
		if fi, _ := os.Stat(filepath.Join(dir, db)); fi == nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", db, fi)
		}
	}

	var acc Accounts
	if b, err := os.ReadFile(filepath.Join(dir, "accounts.json")); err != nil || json.Unmarshal(b, &acc) != nil {
		t.Fatalf("accounts.json: %v", err)
	}
	if len(acc.SFTP) != 1 || acc.SFTP["shop"] != shopHash || len(acc.MariaDB) != 1 || acc.MariaDB["v00001"] != dbHash {
		t.Errorf("accounts = %+v", acc)
	}

	var m ServerManifest
	if b, err := os.ReadFile(filepath.Join(dir, "server.json")); err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatalf("server.json: %v", err)
	}
	var items []string
	for _, it := range m.Items {
		items = append(items, it.Name)
	}
	if !slices.Equal(items, []string{"web.env", "web-acme", "pki-paddock", "md-etc", "phpmyadmin-secret"}) || !m.WebDB {
		t.Errorf("manifest = %+v", m)
	}
	entries := map[string]ServerEntry{}
	for _, en := range m.Entries {
		entries[en.Path] = en
	}
	for path, want := range map[string]ServerEntry{
		"state.db":               {Path: "state.db", User: "root", Group: "root", Mode: 0o600},
		"web.db":                 {Path: "web.db", User: "tester", Group: "testers", Mode: 0o644},
		"pki-paddock/v00001.key": {Path: "pki-paddock/v00001.key", User: "tester", Group: "testers", Mode: 0o600},
		"md-etc/accounts":        {Path: "md-etc/accounts", User: "tester", Group: "testers", Mode: 0o755},
	} {
		if got := entries[path]; got != want {
			t.Errorf("entry %s = %+v, want %+v", path, got, want)
		}
	}

	if all, _ := e.store.ListBackups(ctx, state.ServerItem); len(all) != 1 || all[0].Result != state.BackupOK || all[0].Item != state.ServerItem ||
		all[0].Size == 0 || all[0].Size != all[0].Bytes {
		t.Errorf("records = %+v", all)
	}
	if vhost, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(vhost) != 0 {
		t.Errorf("a server backup is listed for v00001: %+v", vhost)
	}
}

func TestServerBackupFailure(t *testing.T) {
	ctx := context.Background()
	e := serverEnv(t)
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 15<<30 + 10, 100 << 30, nil }
	_, err := runServerBackup(t, e)
	wantCode(t, err, api.CodeLimitExceeded)
	if entries, _ := os.ReadDir(filepath.Join(e.root, "var/backups/paddock/server")); len(entries) != 0 {
		t.Errorf("a failed server backup left %v", entries)
	}
	events, _ := e.store.ListEvents(ctx, 0, 10)
	if len(events) != 1 || events[0].Kind != state.EventBackupFailed || events[0].OwnerID != 0 ||
		!strings.HasPrefix(events[0].Message, "server backup failed: ") {
		t.Errorf("events = %+v", events)
	}
}

func TestServerInPlans(t *testing.T) {
	ctx := context.Background()
	e := serverEnv(t)
	e.run.On(systemdRun).Return(system.Result{Stdout: siteStream(t)}, nil)
	root := e.client(0)

	only := BackupPlanArgs{Name: "server", Schedule: "daily at 02:00", Keep: 2, Server: true, Enabled: true}
	if err := root.Call(ctx, "backup.plan.add", nil, "", only, nil); err != nil {
		t.Fatal(err)
	}
	bad := only
	bad.Name, bad.Owners = "bad", []string{"acme"}
	wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", bad, nil), api.CodeInvalidArgument)
	bad.Owners, bad.Server = nil, false
	wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", bad, nil), api.CodeInvalidArgument)

	for range 3 {
		var run BackupPlanRun
		if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "server"}, &run); err != nil {
			t.Fatal(err)
		}
		if len(run.Backups) != 1 || run.Backups[0].VhostID != "server" || len(run.Failed) != 0 {
			t.Fatalf("server-only run = %+v", run)
		}
		e.now = e.now.Add(24 * time.Hour)
	}
	if kept, _ := e.store.KeptBackups(ctx, state.ServerItem, 0); len(kept) != 0 {
		t.Errorf("by-hand server backups = %+v", kept)
	}
	plan, _ := e.store.BackupPlanByName(ctx, "server")
	if kept, _ := e.store.KeptBackups(ctx, state.ServerItem, plan.ID); len(kept) != 2 {
		t.Errorf("the plan keeps %d server backups, want 2", len(kept))
	}
	if vhost, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(vhost) != 0 {
		t.Errorf("a server-only plan backed up a vhost: %+v", vhost)
	}

	both := nightlyArgs()
	both.Name, both.Server, both.Databases = "everything", true, false
	if err := root.Call(ctx, "backup.plan.add", nil, "", both, nil); err != nil {
		t.Fatal(err)
	}
	var run BackupPlanRun
	if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "everything"}, &run); err != nil {
		t.Fatal(err)
	}
	if len(run.Backups) != 2 || run.Backups[0].VhostID != "v00001" || run.Backups[1].VhostID != "server" {
		t.Errorf("vhosts and server = %+v", run)
	}
}
