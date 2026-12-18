package ops

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
)

const dumpSQL = "CREATE TABLE t (id int);\n"

// siteStream is the tar the helper streams for a small site.
func siteStream(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"public/index.php": "<?php echo 1;", "private/config.php": "<?php return [];"} {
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
	var buf bytes.Buffer
	if _, err := transfer.WriteTar(root, transfer.Roots, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// backupEnv is an active vhost with one database, a helper that streams a small site, and a
// half-empty backup disk.
func backupEnv(t *testing.T) *env {
	t.Helper()
	e, _, _, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	if err := e.store.CreateDatabase(context.Background(), 1, "v00001_app"); err != nil {
		t.Fatal(err)
	}
	e.run.On(systemdRun).Return(system.Result{Stdout: siteStream(t)}, nil)
	e.run.On(setpriv).Return(system.Result{Stdout: []byte(dumpSQL)}, nil)
	return e
}

func runBackup(t *testing.T, e *env) (BackupView, error) {
	t.Helper()
	var v BackupView
	err := e.client(0).Await(context.Background(), "backup.run", nil, "", BackupRunArgs{VhostID: "v00001"}, &v)
	return v, err
}

func TestBackupRun(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	mark := len(e.run.Calls())
	v, err := runBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	want := BackupView{VhostID: "v00001", Location: "/var/backups/paddock", Folder: "v00001/20261117-120000", Files: 2,
		Bytes: v.Bytes}
	if v != want || v.Bytes == 0 {
		t.Errorf("backup = %+v", v)
	}
	loc := filepath.Join(e.root, "var/backups/paddock")
	dir := filepath.Join(loc, v.Folder)
	if got, _ := os.ReadFile(filepath.Join(dir, "files/public/index.php")); string(got) != "<?php echo 1;" {
		t.Errorf("index.php = %q", got)
	}
	gz, err := os.Open(filepath.Join(dir, "db/v00001_app.sql.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(gz)
	if err != nil {
		t.Fatal(err)
	}
	if sql, _ := io.ReadAll(zr); string(sql) != dumpSQL {
		t.Errorf("dump = %q", sql)
	}
	_ = gz.Close()
	var vs state.VhostSettings
	if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err != nil || json.Unmarshal(b, &vs) != nil || vs.ID != "v00001" || vs.Databases[0] != "v00001_app" {
		t.Errorf("settings = %+v, %v", vs, err)
	}
	vroot, err := os.OpenRoot(filepath.Join(loc, "v00001"))
	if err != nil {
		t.Fatal(err)
	}
	defer vroot.Close()
	m, err := transfer.ReadManifest(vroot, filepath.Base(v.Folder))
	if err != nil || m.VhostID != "v00001" || len(m.Databases) != 1 || len(m.Files) < 2 {
		t.Errorf("manifest = %+v, %v", m, err)
	}
	if fi, _ := os.Stat(loc); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("location mode = %v", fi)
	}

	var helper, dump string
	for _, c := range e.run.Calls()[mark:] {
		switch c.Argv[0] {
		case systemdRun:
			helper = strings.Join(c.Argv, " ")
		case setpriv:
			dump = strings.Join(c.Argv, " ")
		}
	}
	for _, want := range []string{"--uid=v00001 --gid=v00001", "--property=ProtectSystem=strict",
		"-- /usr/bin/paddock transfer tar -dir /srv/www/v00001 -include public,private"} {
		if !strings.Contains(helper, want) {
			t.Errorf("helper argv lacks %q:\n%s", want, helper)
		}
	}
	if !strings.Contains(dump, "--reuid=1000000001") || !strings.HasSuffix(dump, "--single-transaction --quick --routines --triggers v00001_app") {
		t.Errorf("dump argv = %s", dump)
	}

	e.now = e.now.Add(time.Hour)
	second, err := runBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	if second.Linked != 2 || second.Files != 2 {
		t.Errorf("second backup = %+v, want both files linked", second)
	}
	a, _ := os.Stat(filepath.Join(dir, "files/public/index.php"))
	b, _ := os.Stat(filepath.Join(loc, second.Folder, "files/public/index.php"))
	if a == nil || b == nil || !os.SameFile(a, b) {
		t.Error("an unchanged file was copied")
	}
	if all, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(all) != 2 || all[0].Result != state.BackupOK || all[0].Linked != 2 {
		t.Errorf("records = %+v", all)
	}
	// Size counts the files, linked or copied, and the dumps; Bytes only what was copied.
	var size int64
	for _, f := range m.Files {
		if f.Type == transfer.EntryFile {
			size += f.Size
		}
	}
	dumpInfo, err := os.Stat(filepath.Join(dir, "db/v00001_app.sql.gz"))
	if err != nil {
		t.Fatal(err)
	}
	size += dumpInfo.Size()
	if all, _ := e.store.ListBackups(ctx, state.VhostItem(1)); all[0].Size != size || all[1].Size != size || all[0].Bytes >= size {
		t.Errorf("sizes = %d and %d, bytes %d, want %d", all[0].Size, all[1].Size, all[0].Bytes, size)
	}
	if kinds := eventKinds(t, e); len(kinds) != 0 {
		t.Errorf("events = %v", kinds)
	}
}

func TestBackupRetention(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	var folders []string
	for range manualKeep + 2 {
		v, err := runBackup(t, e)
		if err != nil {
			t.Fatal(err)
		}
		folders = append(folders, v.Folder)
		e.now = e.now.Add(24 * time.Hour)
	}
	kept, err := e.store.KeptBackups(ctx, state.VhostItem(1), 0)
	if err != nil || len(kept) != manualKeep || kept[0].Folder != folders[len(folders)-1] {
		t.Fatalf("kept = %d, %v", len(kept), err)
	}
	loc := filepath.Join(e.root, "var/backups/paddock")
	for i, f := range folders {
		_, err := os.Stat(filepath.Join(loc, f))
		if gone := os.IsNotExist(err); gone != (i < 2) {
			t.Errorf("%s gone = %v", f, gone)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(loc, folders[len(folders)-1], "files/public/index.php")); string(got) != "<?php echo 1;" {
		t.Error("removing old backups emptied the newest")
	}
}

func TestBackupFailures(t *testing.T) {
	ctx := context.Background()
	loc := func(e *env) string { return filepath.Join(e.root, "var/backups/paddock/v00001") }
	empty := func(t *testing.T, e *env) {
		t.Helper()
		entries, _ := os.ReadDir(loc(e))
		if len(entries) != 0 {
			t.Errorf("a failed backup left %v", entries)
		}
		all, _ := e.store.ListBackups(ctx, state.VhostItem(1))
		events, _ := e.store.ListEvents(ctx, 0, 10)
		if len(all) != 1 || all[0].Result != state.BackupFailed || all[0].Error == "" ||
			len(events) != 1 || events[0].Kind != state.EventBackupFailed || !strings.HasPrefix(events[0].Message, "backup of v00001 failed: ") {
			t.Errorf("records %+v, events %+v", all, events)
		}
	}

	t.Run("below the floor", func(t *testing.T) {
		e := backupEnv(t)
		e.host.DiskSpace = func(string) (uint64, uint64, error) { return 10 << 30, 100 << 30, nil }
		if _, err := runBackup(t, e); err == nil || !strings.Contains(err.Error(), "less than 15 % free") {
			t.Errorf("err = %v", err)
		}
		empty(t, e)
	})
	t.Run("files pass the floor", func(t *testing.T) {
		e := backupEnv(t)
		e.host.DiskSpace = func(string) (uint64, uint64, error) { return 15<<30 + 5, 100 << 30, nil }
		if _, err := runBackup(t, e); err == nil || !strings.Contains(err.Error(), "free space") {
			t.Errorf("err = %v", err)
		}
		empty(t, e)
	})
	t.Run("helper fails", func(t *testing.T) {
		e, _, _, _ := activeVhost(t)
		e.run.On(systemdRun).Fail("permission denied")
		e = backupEnvFrom(t, e)
		if _, err := runBackup(t, e); err == nil {
			t.Error("a failed helper made a backup")
		}
		empty(t, e)
	})
	t.Run("unsafe stream", func(t *testing.T) {
		e, _, _, _ := activeVhost(t)
		e.run.On(systemdRun).Return(system.Result{Stdout: []byte("not a tar archive, just noise")}, nil)
		e = backupEnvFrom(t, e)
		if _, err := runBackup(t, e); err == nil {
			t.Error("a broken stream made a backup")
		}
		empty(t, e)
	})
	t.Run("dump fails", func(t *testing.T) {
		e, _, _, _ := activeVhost(t)
		e.run.On(setpriv).Fail("mariadb-dump: Got error: 1045")
		e = backupEnvFrom(t, e)
		e.run.On(systemdRun).Return(system.Result{Stdout: siteStream(t)}, nil)
		if _, err := runBackup(t, e); err == nil {
			t.Error("a failed dump made a backup")
		}
		empty(t, e)
	})

	e := backupEnv(t)
	e.host.dumping = map[string]bool{"v00001": true}
	wantCode(t, func() error { _, err := runBackup(t, e); return err }(), api.CodeConflict)
	delete(e.host.dumping, "v00001")
	var v BackupView
	wantCode(t, e.client(0).Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "v00009"}, &v), api.CodeNotFound)
	wantCode(t, e.client(0).Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "../x"}, &v), api.CodeInvalidArgument)
}

// backupEnvFrom finishes backupEnv on an env whose earlier rules decide the helper or dump.
func backupEnvFrom(t *testing.T, e *env) *env {
	t.Helper()
	e.host.FS.Owns = func(uint32, int) bool { return true }
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	if err := e.store.CreateDatabase(context.Background(), 1, "v00001_app"); err != nil {
		t.Fatal(err)
	}
	e.run.On(setpriv).Return(system.Result{Stdout: []byte(dumpSQL)}, nil)
	return e
}

func TestBackupLocation(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	root := e.client(0)
	call := func(path string) (BackupLocationView, error) {
		var v BackupLocationView
		err := root.Call(ctx, "backup.location", nil, "", BackupLocationArgs{Path: path}, &v)
		return v, err
	}
	if v, err := call(""); err != nil || v != (BackupLocationView{Location: "/var/backups/paddock", FloorPct: 15}) {
		t.Fatalf("location = %+v, %v", v, err)
	}
	if v, err := call("/mnt/backups"); err != nil || v.Location != "/mnt/backups" {
		t.Fatalf("new location = %+v, %v", v, err)
	}
	if fi, _ := os.Stat(filepath.Join(e.root, "mnt/backups")); fi == nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("new location = %v", fi)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.root, "mnt/backups")); len(entries) != 0 {
		t.Errorf("the hard-link check left %v", entries)
	}

	if err := os.MkdirAll(filepath.Join(e.root, "data/other"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "data/other/notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.root, "data"), filepath.Join(e.root, "mnt/link")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"/etc/paddock-backups", "relative", "/data/other", "/mnt/link/b"} {
		_, err := call(bad)
		wantCode(t, err, api.CodeInvalidArgument)
	}
	floor := func(pct int) (BackupLocationView, error) {
		var v BackupLocationView
		err := root.Call(ctx, "backup.location", nil, "", BackupLocationArgs{FloorPct: &pct}, &v)
		return v, err
	}
	if v, err := floor(10); err != nil || v != (BackupLocationView{Location: "/mnt/backups", FloorPct: 10}) {
		t.Errorf("new floor = %+v, %v", v, err)
	}
	if v, err := floor(0); err != nil || v.FloorPct != 0 {
		t.Errorf("no floor = %+v, %v", v, err)
	}
	for _, bad := range []int{-5, 91} {
		_, err := floor(bad)
		wantCode(t, err, api.CodeInvalidArgument)
	}
	// A refused floor leaves a new location unrecorded too.
	bad := 95
	wantCode(t, root.Call(ctx, "backup.location", nil, "", BackupLocationArgs{Path: "/srv/other", FloorPct: &bad}, nil), api.CodeInvalidArgument)
	if v, _ := call(""); v.Location != "/mnt/backups" || v.FloorPct != 0 {
		t.Errorf("after refused changes = %+v", v)
	}

	e.host.FS.Owns = func(uint32, int) bool { return false }
	_, err := call("/srv/backups")
	wantCode(t, err, api.CodeInvalidArgument)
	if v, _ := call(""); v.Location != "/mnt/backups" {
		t.Errorf("a refused location was recorded: %+v", v)
	}
}
