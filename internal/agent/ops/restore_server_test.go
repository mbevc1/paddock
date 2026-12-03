package ops

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

func TestRestoreAccounts(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	if err := e.store.CreateAccessAccount(ctx, 1, "v00001"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateDBUser(ctx, 1, "v00001_ro", "read"); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	var got RestoredAccounts
	in := Accounts{
		SFTP:    map[string]string{"v00001": shopHash, "v00009": shopHash, "root": shopHash},
		MariaDB: map[string]string{"v00001": dbHash, "v00001_ro": dbHash, "v00001_rw": dbHash, "v00009": dbHash, "root": dbHash},
	}
	if err := e.client(0).Call(ctx, "backup.restore-accounts", nil, "", in, &got); err != nil {
		t.Fatal(err)
	}
	if got.SFTP != 1 || got.MariaDB != 2 ||
		!slices.Equal(got.Skipped, []string{"sftp:root", "sftp:v00009", "mariadb:root", "mariadb:v00001_rw", "mariadb:v00009"}) {
		t.Errorf("restored = %+v", got)
	}
	var chpasswd, sql []string
	for _, c := range e.run.Calls()[mark:] {
		switch c.Argv[0] {
		case "/usr/sbin/chpasswd":
			chpasswd = append(chpasswd, strings.Join(c.Argv, " ")+" < "+string(c.Stdin))
		case "/usr/bin/mariadb":
			sql = append(sql, string(c.Stdin))
		}
	}
	if !slices.Equal(chpasswd, []string{"/usr/sbin/chpasswd -e < v00001:" + shopHash + "\n"}) {
		t.Errorf("chpasswd = %q", chpasswd)
	}
	if !slices.Equal(sql, []string{
		"ALTER USER 'v00001'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING '" + dbHash + "';\n",
		"ALTER USER 'v00001_ro'@'localhost' IDENTIFIED BY PASSWORD '" + dbHash + "';\n",
	}) {
		t.Errorf("sql = %q", sql)
	}

	bad := Accounts{SFTP: map[string]string{"v00001": "plain-text"}, MariaDB: map[string]string{"v00001": "*nothex"}}
	if err := e.client(0).Call(ctx, "backup.restore-accounts", nil, "", bad, &got); err != nil || got.SFTP+got.MariaDB != 0 || len(got.Skipped) != 2 {
		t.Errorf("malformed hashes = %+v, %v", got, err)
	}
}

// restoreEnv makes a server backup, then damages the host so a restore has something to repair.
func restoreEnv(t *testing.T) (*env, string, *[]string, RestoreServerOptions) {
	t.Helper()
	e := serverEnv(t)
	v, err := runServerBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "etc/paddock/web.env"), []byte("broken\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(e.root, "etc/pki/paddock")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.root, "var/lib/paddock/agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "var/lib/paddock/agent/state.db"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	uids := map[string]int{"root": 0, "tester": os.Getuid(), "v00001": 1000000001}
	gids := map[string]int{"root": 0, "testers": os.Getgid()}
	lookup := func(m map[string]int) func(string) (int, error) {
		return func(name string) (int, error) {
			if id, ok := m[name]; ok {
				return id, nil
			}
			return 0, errors.New("unknown")
		}
	}
	o := RestoreServerOptions{
		Dir: "/var/backups/paddock/" + v.Folder, FS: e.host.FS, Run: e.run, Now: func() time.Time { return e.now },
		LookupUser: lookup(uids), LookupGroup: lookup(gids), Out: &bytes.Buffer{},
		Call: func(_ context.Context, op string, _, _ any) error {
			calls = append(calls, op)
			return nil
		},
	}
	return e, filepath.Join(e.root, "var/backups/paddock", v.Folder), &calls, o
}

func commandsSince(e *env, mark int, prefixes ...string) []string {
	var out []string
	for _, c := range e.run.Calls()[mark:] {
		for _, p := range prefixes {
			if c.Argv[0] == p {
				out = append(out, strings.TrimPrefix(strings.Join(c.Argv, " "), e.root))
			}
		}
	}
	return out
}

func TestRestoreServer(t *testing.T) {
	ctx := context.Background()
	e, _, calls, o := restoreEnv(t)
	mark := len(e.run.Calls())
	res, err := RestoreServer(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(e.root, p))
		return string(b)
	}
	if read("etc/paddock/web.env") != "PADDOCK_ACME_EMAIL=ops@example.com\n" || read("etc/pki/paddock/v00001.key") != "KEY" {
		t.Error("the backup's files were not put back")
	}
	if read("etc/paddock/web.env"+res.Kept) != "broken\n" || read("var/lib/paddock/agent/state.db"+res.Kept) != "damaged" {
		t.Errorf("the replaced files were not kept as %s", res.Kept)
	}
	if fi, _ := os.Stat(filepath.Join(e.root, "etc/pki/paddock/v00001.key")); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode = %v", fi)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.root, "var/lib/paddock/agent/state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM vhosts`).Scan(&n); err != nil || n != 1 {
		t.Errorf("restored state.db holds %d vhosts, %v", n, err)
	}
	_ = db.Close()
	chowned := false
	for _, c := range *e.chowns {
		if strings.HasSuffix(c.name, "v00001.key") && c.uid == os.Getuid() {
			chowned = true
		}
	}
	if !chowned {
		t.Errorf("the key was not given its recorded owner: %+v", *e.chowns)
	}

	want := []string{
		"/usr/bin/systemctl stop paddock-web.service paddock-agent.service",
		"/usr/sbin/restorecon -RF /var/lib/paddock/agent/state.db",
		"/usr/sbin/restorecon -RF /var/lib/paddock/web/web.db",
		"/usr/sbin/restorecon -RF /etc/paddock/web.env",
		"/usr/sbin/restorecon -RF /var/lib/paddock/web/acme",
		"/usr/sbin/restorecon -RF /etc/pki/paddock",
		"/usr/sbin/restorecon -RF /etc/httpd/md",
		"/usr/sbin/restorecon -RF /var/lib/paddock/phpmyadmin/secret",
		"/usr/bin/systemctl start paddock-agent.service",
		"/usr/bin/systemctl reload httpd.service",
		"/usr/bin/systemctl start paddock-web.service",
	}
	if got := commandsSince(e, mark, "/usr/bin/systemctl", restorecon); !slices.Equal(got, want) {
		t.Errorf("commands =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Equal(*calls, []string{"backup.restore-accounts", "reconcile.run"}) {
		t.Errorf("agent calls = %q", *calls)
	}
	if len(res.Replaced) != 7 {
		t.Errorf("replaced = %q", res.Replaced)
	}
}

func TestRestoreServerRefuses(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		edit func(t *testing.T, dir string, o *RestoreServerOptions)
		want error
	}{
		"a missing vhost user": {func(_ *testing.T, _ string, o *RestoreServerOptions) {
			lookup := o.LookupUser
			o.LookupUser = func(n string) (int, error) {
				if n == "v00001" {
					return 0, errors.New("unknown")
				}
				return lookup(n)
			}
		}, validate.ErrInvalid},
		"an unknown owner": {func(_ *testing.T, _ string, o *RestoreServerOptions) {
			o.LookupGroup = func(string) (int, error) { return 0, errors.New("unknown") }
		}, validate.ErrInvalid},
		"an unknown item": {func(t *testing.T, dir string, _ *RestoreServerOptions) {
			editManifest(t, dir, `"items":[`, `"items":[{"name":"shadow","source":"/etc/shadow"},`)
		}, transfer.ErrUnsafe},
		"an entry outside": {func(t *testing.T, dir string, _ *RestoreServerOptions) {
			editManifest(t, dir, `"path":"web.env"`, `"path":"web.env/../../etc"`)
		}, transfer.ErrUnsafe},
		"a setuid mode": {func(t *testing.T, dir string, _ *RestoreServerOptions) {
			editManifest(t, dir, `"path":"web.env","user":"tester","group":"testers","mode":416`, `"path":"web.env","user":"tester","group":"testers","mode":2541`)
		}, transfer.ErrUnsafe},
		"a relative folder": {func(_ *testing.T, _ string, o *RestoreServerOptions) {
			o.Dir = "var/backups/paddock/server"
		}, validate.ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			e, dir, calls, o := restoreEnv(t)
			tc.edit(t, dir, &o)
			mark := len(e.run.Calls())
			if _, err := RestoreServer(ctx, o); !errors.Is(err, tc.want) {
				t.Fatalf("RestoreServer = %v, want %v", err, tc.want)
			}
			if got := commandsSince(e, mark, "/usr/bin/systemctl"); len(got) != 0 || len(*calls) != 0 {
				t.Errorf("a refused restore ran %q and called %q", got, *calls)
			}
			if b, _ := os.ReadFile(filepath.Join(e.root, "etc/paddock/web.env")); string(b) != "broken\n" {
				t.Error("a refused restore changed the host")
			}
		})
	}
}

func editManifest(t *testing.T, dir, old, replacement string) {
	t.Helper()
	p := filepath.Join(dir, ServerManifestName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("server.json lacks %s:\n%s", old, b)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(old), []byte(replacement), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreServerRollsBack(t *testing.T) {
	ctx := context.Background()
	e, dir, calls, o := restoreEnv(t)
	// The key has no recorded owner, so its item fails after state.db, web.db and web.env.
	editManifest(t, dir, `{"path":"pki-paddock/v00001.key",`, `{"path":"pki-paddock/other.key",`)
	mark := len(e.run.Calls())
	if _, err := RestoreServer(ctx, o); !errors.Is(err, transfer.ErrUnsafe) {
		t.Fatalf("RestoreServer = %v", err)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(e.root, p))
		return string(b)
	}
	if read("var/lib/paddock/agent/state.db") != "damaged" || read("etc/paddock/web.env") != "broken\n" {
		t.Error("a failed restore did not put the replaced files back")
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/pki/paddock")); !os.IsNotExist(err) {
		t.Error("a failed restore left a folder that was not there before")
	}
	entries, _ := os.ReadDir(filepath.Join(e.root, "etc/paddock"))
	for _, en := range entries {
		if strings.Contains(en.Name(), "before-restore") {
			t.Errorf("rollback left %s", en.Name())
		}
	}
	got := commandsSince(e, mark, "/usr/bin/systemctl")
	if len(got) != 2 || got[1] != "/usr/bin/systemctl start paddock-agent.service paddock-web.service" || len(*calls) != 0 {
		t.Errorf("rollback ran %q and called %q", got, *calls)
	}
}
