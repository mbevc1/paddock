package ops

import (
	archivetar "archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const restoreResult = `{"files":1,"dirs":1,"links":0,"bytes":13}`

// backupRestoreEnv is backupEnv with one backup made, a helper that reports success for extract and
// save, and the backup's folder name.
func backupRestoreEnv(t *testing.T) (*env, *agent.Client, *api.Actor, string) {
	t.Helper()
	e, web, owner, _ := activeVhost(t)
	for _, sub := range []string{"extract", "save"} {
		e.run.OnFunc(func(argv []string) bool { return argv[0] == systemdRun && slices.Contains(argv, sub) }).
			Return(system.Result{Stdout: []byte(restoreResult)}, nil)
	}
	e.run.On(systemdRun).Return(system.Result{Stdout: siteStream(t)}, nil)
	e = backupEnvFrom(t, e)
	v, err := runBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	return e, web, owner, filepath.Base(v.Folder)
}

// helperCalls returns the helper runs with sub since from, and the tar entry names each read.
func helperCalls(t *testing.T, e *env, from int, sub string) ([][]string, [][]string) {
	t.Helper()
	var argvs, names [][]string
	for _, c := range e.run.Calls()[from:] {
		if c.Argv[0] != systemdRun || !slices.Contains(c.Argv, sub) {
			continue
		}
		argvs = append(argvs, c.Argv)
		var got []string
		tr := archivetar.NewReader(bytes.NewReader(c.Stdin))
		for {
			h, err := tr.Next()
			if err != nil {
				if err != io.EOF {
					t.Errorf("reading the stream: %v", err)
				}
				break
			}
			got = append(got, h.Name)
		}
		names = append(names, got)
	}
	return argvs, names
}

func TestRestoreFiles(t *testing.T) {
	ctx := context.Background()
	e, web, owner, name := backupRestoreEnv(t)
	mark := len(e.run.Calls())
	v := runJob(t, web, "backup.restore", owner, BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestoreAll})
	if v.Error != nil {
		t.Fatalf("restore: %+v", v.Error)
	}
	argvs, names := helperCalls(t, e, mark, "extract")
	if len(argvs) != 2 {
		t.Fatalf("helper runs = %v", argvs)
	}
	for i, f := range []string{"public", "private"} {
		joined := strings.Join(argvs[i], " ")
		if !strings.Contains(joined, "extract -dir /srv/www/v00001 -archive - -target "+f+" -replace -in-place -unwrap -max-bytes") {
			t.Errorf("run %d = %s", i, joined)
		}
		if !slices.ContainsFunc(names[i], func(n string) bool { return strings.HasPrefix(n, f+"/") && strings.HasSuffix(n, ".php") }) ||
			slices.ContainsFunc(names[i], func(n string) bool { return !strings.HasPrefix(n, f) }) {
			t.Errorf("run %d streamed %v", i, names[i])
		}
	}
	if !slices.ContainsFunc(e.run.Calls()[mark:], func(c system.Call) bool {
		return slices.Equal(c.Argv, []string{restorecon, "-RF", "/srv/www/v00001/private"})
	}) {
		t.Error("the restored folder was not relabelled")
	}

	root := e.client(0)
	for _, tc := range []struct {
		args BackupRestoreArgs
		code api.Code
	}{
		{BackupRestoreArgs{VhostID: "v00001", Backup: "../x", Files: RestoreAll}, api.CodeInvalidArgument},
		{BackupRestoreArgs{VhostID: "v00001", Backup: "20200101-000000", Files: RestoreAll}, api.CodeNotFound},
		{BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: "logs"}, api.CodeInvalidArgument},
		{BackupRestoreArgs{VhostID: "v00001", Backup: name}, api.CodeInvalidArgument},
		{BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestoreAll, Database: "v00001_app"}, api.CodeInvalidArgument},
	} {
		wantCode(t, root.Await(ctx, "backup.restore", nil, "", tc.args, nil), tc.code)
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	if v := runJob(t, web, "backup.restore", other, BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestoreAll}); v.Error == nil || v.Error.Code != api.CodeNotFound {
		t.Errorf("another owner's restore = %+v", v)
	}

	e.host.dumping = map[string]bool{"v00001": true}
	wantCode(t, root.Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestorePublic}, nil), api.CodeConflict)
	delete(e.host.dumping, "v00001")
}

func TestRestoreRefusesATamperedBackup(t *testing.T) {
	ctx := context.Background()
	e, _, _, name := backupRestoreEnv(t)
	dir := filepath.Join(e.root, "var/backups/paddock/v00001", name)
	manifest := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, bytes.Replace(data, []byte(`"vhost_id":"v00001"`), []byte(`"vhost_id":"v00002"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.client(0).Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestoreAll}, nil), api.CodeInvalidArgument)

	if err := os.WriteFile(manifest, data, 0o600); err != nil {
		t.Fatal(err)
	}
	moved := dir + ".real"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, dir); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.client(0).Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Files: RestoreAll}, nil), api.CodeInvalidArgument)
}

func TestRestoreDatabase(t *testing.T) {
	ctx := context.Background()
	e, web, owner, name := backupRestoreEnv(t)
	mark := len(e.run.Calls())
	v := runJob(t, web, "backup.restore", owner, BackupRestoreArgs{VhostID: "v00001", Backup: name, Database: "v00001_app"})
	if v.Error != nil {
		t.Fatalf("restore: %+v", v.Error)
	}
	var recreated, loaded bool
	for _, c := range e.run.Calls()[mark:] {
		recreated = recreated || c.Argv[0] == "/usr/bin/mariadb" && strings.Contains(string(c.Stdin), "DROP DATABASE")
		loaded = loaded || c.Argv[0] == setpriv && slices.Contains(c.Argv, "--one-database") && string(c.Stdin) == dumpSQL
	}
	if !recreated || !loaded {
		t.Errorf("recreated %v, loaded %v", recreated, loaded)
	}

	root := e.client(0)
	if err := e.store.CreateDatabase(ctx, 1, "v00001_new"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, root.Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Database: "v00001_new"}, nil), api.CodeNotFound)
	wantCode(t, root.Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Database: "v00001_gone"}, nil), api.CodeNotFound)
	wantCode(t, root.Await(ctx, "backup.restore", nil, "", BackupRestoreArgs{VhostID: "v00001", Backup: name, Database: "v00002_app"}, nil), api.CodeInvalidArgument)
}

func TestDownloadBackup(t *testing.T) {
	e, web, owner, name := backupRestoreEnv(t)
	mark := len(e.run.Calls())
	v := runJob(t, web, "backup.download", owner, BackupDownloadArgs{VhostID: "v00001", Backup: name})
	if v.Error != nil || !strings.Contains(string(v.Result), `"file":"backup-`+name+`.tar.gz"`) {
		t.Fatalf("download = %+v", v)
	}
	argvs, names := helperCalls(t, e, mark, "save")
	if len(argvs) != 1 || !strings.Contains(strings.Join(argvs[0], " "), "save -dir /srv/www/v00001 -out transfer/backup-"+name+".tar.gz") {
		t.Fatalf("helper runs = %v", argvs)
	}
	if !slices.Contains(names[0], "db/v00001_app.sql.gz") || !slices.Contains(names[0], "files/public/index.php") ||
		slices.ContainsFunc(names[0], func(n string) bool { return strings.Contains(n, "settings") || strings.Contains(n, "manifest") }) {
		t.Errorf("streamed %v", names[0])
	}
}

func TestOwnersListTheirBackups(t *testing.T) {
	ctx := context.Background()
	_, web, owner, name := backupRestoreEnv(t)
	var list []BackupRecordView
	if err := web.Call(ctx, "backup.list", owner, "", BackupListArgs{VhostID: "v00001"}, &list); err != nil || len(list) != 1 || !strings.HasSuffix(list[0].Folder, name) {
		t.Errorf("owner list = %+v, %v", list, err)
	}
	wantCode(t, web.Call(ctx, "backup.list", owner, "", BackupListArgs{VhostID: ServerBackupDir}, nil), api.CodeForbidden)
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "backup.list", other, "", BackupListArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}

func TestVhostBackups(t *testing.T) {
	ctx := context.Background()
	e, web, owner, name := backupRestoreEnv(t)
	root := e.client(0)
	a := nightlyArgs()
	paused := nightlyArgs()
	paused.Name, paused.Enabled = "paused", false
	for _, p := range []BackupPlanArgs{a, paused} {
		if err := root.Call(ctx, "backup.plan.add", nil, "", p, nil); err != nil {
			t.Fatal(err)
		}
	}
	var v VhostBackupsView
	if err := web.Call(ctx, "backup.vhost", owner, "", VhostIDArgs{VhostID: "v00001"}, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Plans) != 1 || v.Plans[0].Name != "nightly" || v.Plans[0].Schedule != "daily at 03:00" {
		t.Errorf("plans = %+v", v.Plans)
	}
	recorded, _ := e.store.ListBackups(ctx, state.VhostItem(1))
	if len(v.Backups) != 1 || v.Backups[0].Name != name || !v.Backups[0].Files || v.Backups[0].Plan != "" ||
		!slices.Equal(v.Backups[0].Databases, []string{"v00001_app"}) || len(recorded) != 1 || recorded[0].Size == 0 ||
		v.Backups[0].Size != recorded[0].Size {
		t.Errorf("backups = %+v", v.Backups)
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "backup.vhost", other, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}

func TestBackupSummary(t *testing.T) {
	ctx := context.Background()
	e, web, owner, name := backupRestoreEnv(t)
	var items []BackupItemView
	if err := web.Call(ctx, "backup.summary", owner, "", VhostListArgs{OwnerID: 999}, &items); err != nil ||
		len(items) != 1 || items[0].VhostID != "v00001" || items[0].Last == nil || !strings.HasSuffix(items[0].Last.Folder, name) {
		t.Fatalf("owner summary = %+v, %v", items, err)
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	if err := web.Call(ctx, "backup.summary", other, "", VhostListArgs{OwnerID: owner.OwnerID}, &items); err != nil || len(items) != 0 {
		t.Errorf("another owner's summary = %+v, %v", items, err)
	}
	if err := e.client(0).Call(ctx, "backup.summary", nil, "", VhostListArgs{}, &items); err != nil || len(items) != 1 || items[0].VhostID == ServerBackupDir {
		t.Errorf("root summary = %+v, %v", items, err)
	}
}
