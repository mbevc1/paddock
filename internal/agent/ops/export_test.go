package ops

import (
	archivetar "archive/tar"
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

// exportEnv is a vhost with one backup, an SFTP account with a password hash and a primary DB
// user whose hash MariaDB reports.
func exportEnv(t *testing.T) (*env, string) {
	t.Helper()
	e, _, _, name := backupRestoreEnv(t)
	if err := e.store.CreateAccessAccount(context.Background(), 1, "shop"); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(e.root, "etc/shadow")
	if err := os.MkdirAll(filepath.Dir(shadow), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shadow, []byte("shop:"+shopHash+":19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/bin/mariadb").Return(system.Result{Stdout: []byte("v00001\t" + dbHash + "\n")}, nil)
	return e, name
}

// readExport returns an export's entry names in order, its settings and its manifest.
func readExport(t *testing.T, file string) ([]string, state.VhostSettings, transfer.Manifest) {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := archivetar.NewReader(gz)
	var names []string
	var vs state.VhostSettings
	var m transfer.Manifest
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, vs, m
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		switch h.Name {
		case transfer.SettingsName:
			err = json.NewDecoder(tr).Decode(&vs)
		case transfer.ManifestName:
			err = json.NewDecoder(tr).Decode(&m)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestExportVhost(t *testing.T) {
	ctx := context.Background()
	e, name := exportEnv(t)
	root := e.client(0)
	var v ExportView
	if err := root.Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001", Backup: name}, &v); err != nil {
		t.Fatal(err)
	}
	if want := "/var/backups/paddock/exports/v00001-" + name + ".tar.gz"; v.File != want || v.Backup != "v00001/"+name || v.Bytes == 0 {
		t.Errorf("export = %+v, want file %s", v, want)
	}
	file := filepath.Join(e.root, v.File)
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file = %v, %v; want mode 0600", fi, err)
	}
	if fi, _ := os.Stat(filepath.Dir(file)); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("exports folder = %v, want mode 0700", fi)
	}
	names, vs, m := readExport(t, file)
	if names[0] != transfer.SettingsName || names[len(names)-1] != transfer.ManifestName {
		t.Errorf("entries = %q, want settings first and the manifest last", names)
	}
	if !strings.Contains(strings.Join(names, " "), "db/v00001_app.sql.gz") || m.VhostID != "v00001" || m.Kind != transfer.KindFull {
		t.Errorf("entries = %q, manifest = %+v", names, m)
	}
	// The backup predates the SFTP account, and an export holds what its backup recorded.
	if vs.Access != nil || vs.PrimaryDB == nil || vs.PrimaryDB.PasswordHash != dbHash {
		t.Errorf("settings = access %+v, primary DB %+v; want no account and the DB user's hash", vs.Access, vs.PrimaryDB)
	}
	if folder, _ := os.ReadFile(filepath.Join(e.root, "var/backups/paddock/v00001", name, transfer.SettingsName)); strings.Contains(string(folder), "password_hash") {
		t.Error("the backup folder's own settings gained the password hashes")
	}

	wantCode(t, root.Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001", Backup: name}, nil), api.CodeConflict)

	e.now = e.now.Add(time.Minute)
	var fresh ExportView
	if err := root.Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001"}, &fresh); err != nil {
		t.Fatal(err)
	}
	if fresh.Backup == v.Backup || !strings.HasPrefix(fresh.Backup, "v00001/") {
		t.Errorf("a fresh export packs %s, want a new backup", fresh.Backup)
	}
	if list, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(list) != 2 {
		t.Errorf("backups after a fresh export = %d, want 2", len(list))
	}
	if _, vs, _ := readExport(t, filepath.Join(e.root, fresh.File)); vs.Access == nil || vs.Access.PasswordHash != shopHash {
		t.Errorf("fresh export's access = %+v, want the account's password hash", vs.Access)
	}
}

func TestExportOnlyForRoot(t *testing.T) {
	ctx := context.Background()
	e, name := exportEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	wantCode(t, web.Call(ctx, "vhost.export", admin, "", ExportArgs{VhostID: "v00001", Backup: name}, nil), api.CodeForbidden)
	if entries, _ := os.ReadDir(filepath.Join(e.root, "var/backups/paddock", ExportDir)); len(entries) != 0 {
		t.Errorf("a refused export left %d files", len(entries))
	}
}

func TestExportRefusesPartialBackups(t *testing.T) {
	ctx := context.Background()
	e, _ := exportEnv(t)
	e.now = e.now.Add(time.Minute)
	b, err := BackupVhost(ctx, e.store, e.host, "v00001", 0, manualKeep, BackupContents{Databases: true})
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.client(0).Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001", Backup: filepath.Base(b.Folder)}, nil), api.CodeInvalidArgument)
	wantCode(t, e.client(0).Await(ctx, "vhost.export", nil, "", ExportArgs{VhostID: "v00001", Backup: "../etc"}, nil), api.CodeInvalidArgument)
}
