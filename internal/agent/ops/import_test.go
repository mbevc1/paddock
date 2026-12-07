package ops

import (
	"context"
	"errors"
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

// importEnv exports v00001, which has a database, an SFTP account with a password hash and a
// primary DB user whose hash MariaDB reports, and returns the export's path. prepare changes
// the vhost before the export.
func importEnv(t *testing.T, prepare ...func(*env)) (*env, string) {
	t.Helper()
	ctx := context.Background()
	e, _, _, _ := backupRestoreEnv(t)
	for _, p := range prepare {
		p(e)
	}
	if err := e.store.CreateAccessAccount(ctx, 1, "v00001"); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(e.root, "etc/shadow")
	if err := os.MkdirAll(filepath.Dir(shadow), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shadow, []byte("v00001:"+shopHash+":19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/bin/mariadb").Return(system.Result{Stdout: []byte("v00001\t" + dbHash + "\n")}, nil)
	e.now = e.now.Add(time.Minute)
	var v ExportView
	if err := e.client(0).Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001"}, &v); err != nil {
		t.Fatal(err)
	}
	return e, v.File
}

// deleteForImport removes v00001 as an admin would, so its export can come back, and returns
// that admin.
func deleteForImport(t *testing.T, e *env) *api.Actor {
	t.Helper()
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	if v := runJob(t, web, "vhost.delete", admin, VhostDeleteArgs{VhostID: "v00001", Confirm: "shop.example.com"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	return admin
}

func importCall(e *env, file string) (ImportView, error) {
	var v ImportView
	err := e.client(0).Await(context.Background(), "vhost.import", nil, "", ImportArgs{File: file, Owner: "acme"}, &v)
	return v, err
}

func TestImportVhost(t *testing.T) {
	ctx := context.Background()
	e, file := importEnv(t)
	wantCode(t, func() error { _, err := importCall(e, file); return err }(), api.CodeConflict)

	deleteForImport(t, e)
	mark := len(e.run.Calls())
	v, err := importCall(e, file)
	if err != nil {
		t.Fatal(err)
	}
	if v.VhostID != "v00001" || v.Primary != "shop.example.com" || !v.Access || !slices.Equal(v.Databases, []string{"v00001_app"}) {
		t.Errorf("import = %+v", v)
	}
	sv, err := e.store.GetVhost(ctx, 1)
	if err != nil || sv.Status != state.VhostActive {
		t.Fatalf("imported vhost = %+v, %v", sv, err)
	}
	if dbs, _ := e.store.ListDatabases(ctx, 1); !slices.Equal(dbs, []string{"v00001_app"}) {
		t.Errorf("databases = %q", dbs)
	}
	var extracted, dumped, hashed, dbHashed bool
	for _, c := range e.run.Calls()[mark:] {
		line, stdin := strings.Join(c.Argv, " "), string(c.Stdin)
		switch {
		case c.Argv[0] == systemdRun && strings.Contains(line, " extract "):
			extracted = true
		case c.Argv[0] == chpasswd && slices.Contains(c.Argv, "-e"):
			hashed = stdin == "v00001:"+shopHash+"\n"
		case strings.Contains(stdin, dumpSQL):
			dumped = strings.Contains(line, "v00001_app")
		case strings.Contains(stdin, dbHash):
			dbHashed = dbHashed || strings.Contains(stdin, "v00001")
		}
	}
	if !extracted || !dumped || !hashed || !dbHashed {
		t.Errorf("files extracted %v, dump loaded %v, SFTP hash set %v, DB hash set %v", extracted, dumped, hashed, dbHashed)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.root, "var/backups/paddock", ExportDir)); len(entries) != 1 {
		t.Errorf("the exports folder holds %d entries, want only the export", len(entries))
	}
}

func TestImportKeepsPlainHTTP(t *testing.T) {
	e, file := importEnv(t, func(e *env) {
		if err := e.store.SetVhostAllowHTTP(context.Background(), 1, true); err != nil {
			t.Fatal(err)
		}
	})
	deleteForImport(t, e)
	if _, err := importCall(e, file); err != nil {
		t.Fatal(err)
	}
	if !vhostState(t, e).AllowHTTP {
		t.Error("the imported site redirects plain HTTP")
	}
	if front := frontConfig(t, e); !strings.Contains(front, plainHTTPProxy) {
		t.Errorf("front:\n%s", front)
	}
}

func TestImportRollsBack(t *testing.T) {
	ctx := context.Background()
	e, file := importEnv(t)
	deleteForImport(t, e)
	e.run.OnCall(func(c system.Call) bool { return c.Argv[0] == chpasswd && slices.Contains(c.Argv, "-e") }).
		Return(system.Result{}, errors.New("chpasswd failed"))
	if _, err := importCall(e, file); err == nil {
		t.Fatal("a failed step did not fail the import")
	}
	if _, err := e.store.GetVhost(ctx, 1); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("a failed import left vhost v00001: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.root, "var/backups/paddock", ExportDir)); len(entries) != 1 {
		t.Errorf("a failed import left %d entries in the exports folder", len(entries))
	}
}

func TestImportRefuses(t *testing.T) {
	ctx := context.Background()
	e, file := importEnv(t)
	admin := deleteForImport(t, e)
	junk := filepath.Join(e.root, "root/junk.tar.gz")
	if err := os.MkdirAll(filepath.Dir(junk), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(junk, []byte("not an export"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args ImportArgs
		code api.Code
	}{
		"junk":             {ImportArgs{File: "/root/junk.tar.gz", Owner: "acme"}, api.CodeInvalidArgument},
		"missing":          {ImportArgs{File: "/root/none.tar.gz", Owner: "acme"}, api.CodeNotFound},
		"relative":         {ImportArgs{File: "exports/x.tar.gz", Owner: "acme"}, api.CodeInvalidArgument},
		"an unknown owner": {ImportArgs{File: file, Owner: "nobody"}, api.CodeNotFound},
	} {
		err := e.client(0).Await(ctx, "vhost.import", nil, "", c.args, nil)
		if e := api.AsError(err); e == nil || e.Code != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
	if _, err := e.store.GetVhost(ctx, 1); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("a refused import created v00001: %v", err)
	}
	wantCode(t, e.client(webUID).Call(ctx, "vhost.import", admin, "", ImportArgs{File: file, Owner: "acme"}, nil), api.CodeForbidden)
}

// definerDump is a dump that names its vhost's database and primary DB user, as a view and a
// trigger do.
const definerDump = "CREATE TABLE `t` (`id` int);\n/*!50013 DEFINER=`v00001`@`localhost` */ VIEW `v` AS select `v00001_app`.`t`.`id` AS `id` from `v00001_app`.`t`;\n"

// renumberEnv exports v00001, whose dump holds definerDump, deletes it, and gives its number to
// another vhost, so its export can come back only under a new number.
func renumberEnv(t *testing.T) (*env, string) {
	t.Helper()
	ctx := context.Background()
	e, _, owner, _ := activeVhost(t)
	e.run.OnFunc(func(argv []string) bool { return argv[0] == setpriv && slices.Contains(argv, mariadbDumpBin) }).
		Return(system.Result{Stdout: []byte(definerDump)}, nil)
	for _, sub := range []string{"extract", "save"} {
		e.run.OnFunc(func(argv []string) bool { return argv[0] == systemdRun && slices.Contains(argv, sub) }).
			Return(system.Result{Stdout: []byte(restoreResult)}, nil)
	}
	e.run.On(systemdRun).Return(system.Result{Stdout: siteStream(t)}, nil)
	e = backupEnvFrom(t, e)
	e.run.On("/usr/bin/mariadb").Return(system.Result{Stdout: []byte("v00001\t" + dbHash + "\n")}, nil)
	var v ExportView
	if err := e.client(0).Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001"}, &v); err != nil {
		t.Fatal(err)
	}
	deleteForImport(t, e)
	if _, err := e.store.ImportVhost(ctx, 1, owner.OwnerID, "8.4", "other.example.com", nil); err != nil {
		t.Fatal(err)
	}
	return e, v.File
}

func TestImportRenumbers(t *testing.T) {
	ctx := context.Background()
	e, file := renumberEnv(t)
	err := e.client(0).Await(ctx, "vhost.import", nil, "", ImportArgs{File: file, Owner: "acme"}, nil)
	if ae := api.AsError(err); ae == nil || ae.Code != api.CodeConflict || !strings.Contains(ae.Message, "--renumber") {
		t.Fatalf("a taken number without --renumber: %v", err)
	}

	mark := len(e.run.Calls())
	var v ImportView
	if err := e.client(0).Await(ctx, "vhost.import", nil, "", ImportArgs{File: file, Owner: "acme", Renumber: true}, &v); err != nil {
		t.Fatal(err)
	}
	if v.VhostID != "v00002" || v.RenumberedFrom != "v00001" || !slices.Equal(v.Databases, []string{"v00002_app"}) {
		t.Errorf("import = %+v", v)
	}
	if dbs, _ := e.store.ListDatabases(ctx, 2); !slices.Equal(dbs, []string{"v00002_app"}) {
		t.Errorf("databases = %q", dbs)
	}
	notes := strings.Join(v.Notes, "\n")
	for _, want := range []string{"database v00001_app is now v00002_app", "DB user v00001 is now v00002", "below /srv/www/v00001 are now below /srv/www/v00002"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	var loaded, hashed bool
	for _, c := range e.run.Calls()[mark:] {
		stdin := string(c.Stdin)
		switch {
		case strings.Contains(stdin, "CREATE TABLE `t`"):
			loaded = strings.Contains(strings.Join(c.Argv, " "), "v00002_app") &&
				strings.Contains(stdin, "DEFINER=`v00002`@`localhost`") && strings.Contains(stdin, "from `v00002_app`.`t`") &&
				!strings.Contains(stdin, "v00001")
		case strings.Contains(stdin, dbHash):
			hashed = strings.Contains(stdin, "v00002") && !strings.Contains(stdin, "v00001")
		}
	}
	if !loaded || !hashed {
		t.Errorf("dump loaded renamed into v00002_app %v, DB hash set for v00002 %v", loaded, hashed)
	}
}

func TestFilesNaming(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"public/wp-config.php": "define('DB_NAME', 'v00012_app');",
		"public/index.php":     "<?php echo 1;",
		"private/env":          "PATH=/srv/www/v00012/private",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, more := filesNaming(root, "v00012")
	if !slices.Equal(got, []string{"private/env", "public/wp-config.php"}) || more {
		t.Errorf("filesNaming = %q, more %v", got, more)
	}
}
