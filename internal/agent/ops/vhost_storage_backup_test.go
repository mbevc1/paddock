package ops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
)

// privateStream is the tar the helper streams for a redirect's private space.
func privateStream(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "private"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private/notes.txt"), []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var buf bytes.Buffer
	if _, err := transfer.WriteTar(root, []string{"private"}, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// storageBackupEnv is a redirect with its private space on, a helper that streams that space and
// reports success for extract and save, and a half-empty backup disk.
func storageBackupEnv(t *testing.T) (*env, *agent.Client, *api.Actor) {
	t.Helper()
	e, web, owner, _, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	e.host.FS.Owns = func(uint32, int) bool { return true }
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	for _, sub := range []string{"extract", "save"} {
		e.run.OnFunc(func(argv []string) bool { return argv[0] == systemdRun && slices.Contains(argv, sub) }).
			Return(system.Result{Stdout: []byte(restoreResult)}, nil)
	}
	e.run.On(systemdRun).Return(system.Result{Stdout: privateStream(t)}, nil)
	return e, web, owner
}

func TestRedirectStorageBackup(t *testing.T) {
	ctx := context.Background()
	e, web, owner := storageBackupEnv(t)
	mark := len(e.run.Calls())
	v, err := runBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	if v.VhostID != "v00001" || v.Files != 1 {
		t.Errorf("backup = %+v", v)
	}
	dir := filepath.Join(e.root, "var/backups/paddock", v.Folder)
	if got, _ := os.ReadFile(filepath.Join(dir, "files/private/notes.txt")); string(got) != "kept" {
		t.Errorf("notes.txt = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "db")); !os.IsNotExist(err) {
		t.Errorf("a redirect's backup holds dumps: %v", err)
	}
	var helper string
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == systemdRun {
			helper = strings.Join(c.Argv, " ")
		}
		if c.Argv[0] == setpriv || c.Argv[0] == "/usr/bin/mariadb" {
			t.Errorf("a redirect's backup ran %q", c.Argv)
		}
	}
	for _, want := range []string{"--uid=v00001 --gid=v00001", "--property=BindPaths=/srv/www/v00001 --property=",
		"-- /usr/bin/paddock transfer tar -dir /srv/www/v00001 -include private"} {
		if !strings.Contains(helper, want) {
			t.Errorf("helper argv lacks %q:\n%s", want, helper)
		}
	}
	if strings.Contains(helper, "/run/paddock/fpm") || strings.Contains(helper, "public") {
		t.Errorf("helper argv = %s", helper)
	}

	var bv VhostBackupsView
	if err := web.Call(ctx, "backup.vhost", owner, "", VhostIDArgs{VhostID: "v00001"}, &bv); err != nil || len(bv.Backups) != 1 || !bv.Backups[0].Files {
		t.Errorf("backup.vhost = %+v, %v", bv, err)
	}
	var items []BackupItemView
	if err := web.Call(ctx, "backup.summary", owner, "", VhostListArgs{}, &items); err != nil || len(items) != 1 || items[0].VhostID != "v00001" || items[0].Last == nil {
		t.Errorf("backup.summary = %+v, %v", items, err)
	}
	name := filepath.Base(v.Folder)

	mark = len(e.run.Calls())
	if j := runJob(t, web, "backup.restore", owner, BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestorePrivate}); j.Error != nil {
		t.Fatalf("restore: %+v", j.Error)
	}
	argvs, names := helperCalls(t, e, mark, "extract")
	if len(argvs) != 1 || !strings.Contains(strings.Join(argvs[0], " "), "extract -dir /srv/www/v00001 -archive - -target private -replace -in-place -unwrap") ||
		!slices.Contains(names[0], "private/notes.txt") {
		t.Errorf("restore runs = %v, streamed %v", argvs, names)
	}
	for _, f := range []string{RestorePublic, RestoreAll} {
		j := runJob(t, web, "backup.restore", owner, BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: f})
		if wantJobError(t, j, api.CodeInvalidArgument); j.Error == nil || !strings.Contains(j.Error.Message, "only a private folder") {
			t.Errorf("restore %s = %+v", f, j.Error)
		}
	}
	wantJobError(t, runJob(t, web, "backup.restore", owner, BackupRestoreArgs{VhostID: "v00001", Backup: name, Database: "v00001_app"}), api.CodeConflict)

	mark = len(e.run.Calls())
	if j := runJob(t, web, "backup.download", owner, BackupDownloadArgs{VhostID: "v00001", Backup: name}); j.Error != nil {
		t.Fatalf("download: %+v", j.Error)
	}
	if argvs, names := helperCalls(t, e, mark, "save"); len(argvs) != 1 || !slices.Contains(names[0], "files/private/notes.txt") {
		t.Errorf("download runs = %v, streamed %v", argvs, names)
	}
	archive := filepath.Join(e.root, "srv/www/v00001", TransferDir, "backup-"+name+".tar.gz")
	if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	var list []DumpFile
	if err := web.Call(ctx, "files.archives.list", owner, "", VhostIDArgs{VhostID: "v00001"}, &list); err != nil || len(list) != 1 {
		t.Errorf("files.archives.list = %+v, %v", list, err)
	}
	if err := web.Call(ctx, "files.archives.delete", owner, "", DumpArgs{VhostID: "v00001", File: "backup-" + name + ".tar.gz"}, nil); err != nil {
		t.Errorf("files.archives.delete: %v", err)
	}
}

func TestRedirectStorageInBackupPlans(t *testing.T) {
	ctx := context.Background()
	e, _, _ := storageBackupEnv(t)
	root := e.client(0)
	dbOnly := nightlyArgs()
	dbOnly.Name, dbOnly.Files = "databases", false
	listed := nightlyArgs()
	listed.Name, listed.Vhosts = "listed", []string{"v00001"}
	for _, p := range []BackupPlanArgs{nightlyArgs(), dbOnly, listed} {
		if err := root.Call(ctx, "backup.plan.add", nil, "", p, nil); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
	}
	var run BackupPlanRun
	if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "nightly"}, &run); err != nil ||
		len(run.Backups) != 1 || run.Backups[0].VhostID != "v00001" || len(run.Failed) != 0 {
		t.Errorf("nightly = %+v, %v", run, err)
	}
	var dbRun BackupPlanRun
	if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "databases"}, &dbRun); err != nil || len(dbRun.Backups)+len(dbRun.Failed) != 0 {
		t.Errorf("a databases-only plan covered the redirect: %+v, %v", dbRun, err)
	}
}

// Without its private space, a redirect has nothing to back up.
func TestRedirectWithoutStorageRefusesBackups(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, mark := redirectVhost(t)
	root := e.client(0)
	wantCode(t, root.Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "v00001"}, nil), api.CodeConflict)
	listed := nightlyArgs()
	listed.Vhosts = []string{"v00001"}
	wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", listed, nil), api.CodeConflict)
	wantCode(t, web.Call(ctx, "backup.vhost", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeConflict)
	wantCode(t, web.Call(ctx, "files.archives.list", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeConflict)
	wantJobError(t, runJob(t, web, "backup.download", owner, BackupDownloadArgs{VhostID: "v00001", Backup: "20261117-120000"}), api.CodeConflict)
	var items []BackupItemView
	if err := web.Call(ctx, "backup.summary", owner, "", VhostListArgs{}, &items); err != nil || len(items) != 0 {
		t.Errorf("backup.summary = %+v, %v", items, err)
	}
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("refused operations ran %q", got)
	}
}
