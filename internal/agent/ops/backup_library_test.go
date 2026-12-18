package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
)

// libraryStream is the tar the helper streams for a library holding files below folder.
func libraryStream(t *testing.T, folder string, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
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
	if _, err := transfer.WriteTarIn(root, []string{folder}, []string{folder}, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// libraryBackupEnv is owner acme with its account and library, a helper that streams the
// library, and a half-empty backup disk.
func libraryBackupEnv(t *testing.T) *env {
	t.Helper()
	return libraryBackupEnvWith(t, libraryStream(t, "o00001", map[string]string{"o00001/vendor/autoload.php": "<?php // autoload"}))
}

func libraryBackupEnvWith(t *testing.T, stream []byte) *env {
	t.Helper()
	e, _, _, _ := libraryEnv(t)
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	e.run.On(systemdRun).Return(system.Result{Stdout: stream}, nil)
	return e
}

func runLibraryBackup(t *testing.T, e *env) (BackupView, error) {
	t.Helper()
	var v BackupView
	err := e.client(0).Await(context.Background(), "backup.run", nil, "", BackupRunArgs{VhostID: "library-o00001"}, &v)
	return v, err
}

func TestLibraryBackup(t *testing.T) {
	ctx := context.Background()
	e := libraryBackupEnv(t)
	mark := len(e.run.Calls())
	v, err := runLibraryBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	if v.VhostID != "library-o00001" || !strings.HasPrefix(v.Folder, "o00001/") || v.Files != 1 || v.Linked != 0 {
		t.Errorf("backup = %+v", v)
	}
	loc := filepath.Join(e.root, "var/backups/paddock")
	if got, _ := os.ReadFile(filepath.Join(loc, v.Folder, "files/o00001/vendor/autoload.php")); string(got) != "<?php // autoload" {
		t.Errorf("autoload.php = %q", got)
	}
	root, err := os.OpenRoot(filepath.Join(loc, "o00001"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if m, err := transfer.ReadManifest(root, filepath.Base(v.Folder)); err != nil || m.Library != "o00001" || m.VhostID != "" {
		t.Errorf("manifest = %+v, %v", m, err)
	}
	var helper string
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == systemdRun {
			helper = strings.Join(c.Argv, " ")
		}
	}
	for _, want := range []string{"--uid=o00001", "--gid=o00001", "transfer tar -include o00001 -dir /srv/www/lib -roots o00001"} {
		if !strings.Contains(helper, want) {
			t.Errorf("helper argv lacks %q:\n%s", want, helper)
		}
	}

	e.now = e.now.Add(time.Minute)
	again, err := runLibraryBackup(t, e)
	if err != nil || again.Files != 1 || again.Linked != 1 {
		t.Errorf("second backup = %+v, %v; want its file linked", again, err)
	}
	autoload := int64(len("<?php // autoload"))
	if list, _ := e.store.ListBackups(ctx, state.LibraryItem(1)); len(list) != 2 || list[0].Size != autoload || list[1].Size != autoload {
		t.Errorf("library backups = %+v, want each of size %d", list, autoload)
	}
	if list, _ := e.store.ListBackups(ctx, state.ServerItem); len(list) != 0 {
		t.Errorf("library backups count as server backups: %+v", list)
	}
}

func TestLibraryBackupListAndStatus(t *testing.T) {
	ctx := context.Background()
	e := libraryBackupEnv(t)
	if _, err := runLibraryBackup(t, e); err != nil {
		t.Fatal(err)
	}
	web := e.client(webUID)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: 1}
	var list []BackupRecordView
	if err := web.Call(ctx, "backup.list", owner, "", BackupListArgs{VhostID: "library-o00001"}, &list); err != nil || len(list) != 1 {
		t.Errorf("owner's backup.list = %+v, %v", list, err)
	}
	stranger := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: 2}
	wantCode(t, web.Call(ctx, "backup.list", stranger, "", BackupListArgs{VhostID: "library-o00001"}, nil), api.CodeNotFound)
	for _, bad := range []string{"library-o1", "library-o00000", "library-x00001", "library-o+0001"} {
		wantCode(t, e.client(0).Call(ctx, "backup.list", nil, "", BackupListArgs{VhostID: bad}, nil), api.CodeInvalidArgument)
	}

	var items []BackupItemView
	if err := web.Call(ctx, "backup.summary", owner, "", VhostListArgs{}, &items); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(items, func(it BackupItemView) bool { return it.VhostID == "library-o00001" })
	if i < 0 || !items[i].Library || items[i].Owner != "acme" || items[i].Last == nil || items[i].LastOK.IsZero() {
		t.Errorf("summary = %+v", items)
	}
	if err := web.Call(ctx, "backup.summary", stranger, "", VhostListArgs{}, &items); err != nil ||
		slices.ContainsFunc(items, func(it BackupItemView) bool { return it.Library }) {
		t.Errorf("another owner's summary = %+v, %v", items, err)
	}
}

// Plans of all vhosts or of named owners back up those owners' libraries; plans of chosen
// vhosts, and plans without files, do not.
func TestPlansCoverLibrariesByOwner(t *testing.T) {
	ctx := context.Background()
	e := libraryBackupEnv(t)
	root := e.client(0)
	add := func(name string, mutate func(*BackupPlanArgs)) {
		t.Helper()
		a := nightlyArgs()
		a.Name = name
		mutate(&a)
		if err := root.Call(ctx, "backup.plan.add", nil, "", a, nil); err != nil {
			t.Fatal(err)
		}
	}
	add("all", func(*BackupPlanArgs) {})
	add("acme", func(a *BackupPlanArgs) { a.Owners = []string{"acme"} })
	add("dbs", func(a *BackupPlanArgs) { a.Files = false })
	run := func(name string) BackupPlanRun {
		t.Helper()
		var r BackupPlanRun
		if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: name}, &r); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(time.Minute)
		return r
	}
	for _, name := range []string{"all", "acme"} {
		if r := run(name); len(r.Backups) != 1 || r.Backups[0].VhostID != "library-o00001" || len(r.Failed) != 0 {
			t.Errorf("plan %s = %+v", name, r)
		}
	}
	if r := run("dbs"); len(r.Backups) != 0 {
		t.Errorf("a databases-only plan backed up %+v", r.Backups)
	}
	var st BackupStatusView
	if err := root.Call(ctx, "backup.status", nil, "", struct{}{}, &st); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(st.Items, func(it BackupItemView) bool { return it.VhostID == "library-o00001" })
	if i < 0 || !slices.Equal(st.Items[i].Plans, []string{"acme", "all"}) {
		t.Errorf("status items = %+v", st.Items)
	}
	if kept, _ := e.store.KeptBackups(ctx, state.LibraryItem(1), 0); len(kept) != 0 {
		t.Errorf("plan backups counted as by hand: %+v", kept)
	}
}

func TestLibraryBackupRefusals(t *testing.T) {
	ctx := context.Background()
	e := libraryBackupEnvWith(t, siteStream(t))
	wantCode(t, e.client(0).Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "library-o00002"}, nil), api.CodeNotFound)

	if _, err := runLibraryBackup(t, e); err == nil {
		t.Fatal("a stream outside the library was backed up")
	}
	list, _ := e.store.ListBackups(ctx, state.LibraryItem(1))
	if len(list) != 1 || list[0].Result != state.BackupFailed {
		t.Errorf("records = %+v", list)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.root, "var/backups/paddock/o00001")); len(entries) != 0 {
		t.Errorf("a failed backup left %v", entries)
	}
	events, err := e.store.ListEvents(ctx, 0, 10)
	if err != nil || !slices.ContainsFunc(events, func(ev state.Event) bool {
		return ev.Kind == state.EventBackupFailed && ev.OwnerID == 1 && ev.VhostN == 0 && strings.Contains(ev.Message, "library-o00001")
	}) {
		t.Errorf("events = %+v, %v", events, err)
	}

	if err := e.client(0).Await(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.client(0).Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "library-o00001"}, nil), api.CodeConflict)
}

// libraryRestoreEnv is libraryBackupEnv with one backup made, a helper that reports success for
// extract and save, and the backup's folder name.
func libraryRestoreEnv(t *testing.T) (*env, *agent.Client, *api.Actor, string) {
	t.Helper()
	e, web, owner, _ := libraryEnv(t)
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	for _, sub := range []string{"extract", "save"} {
		e.run.OnFunc(func(argv []string) bool { return argv[0] == systemdRun && slices.Contains(argv, sub) }).
			Return(system.Result{Stdout: []byte(restoreResult)}, nil)
	}
	e.run.On(systemdRun).Return(system.Result{Stdout: libraryStream(t, "o00001",
		map[string]string{"o00001/vendor/autoload.php": "<?php // autoload"})}, nil)
	v, err := runLibraryBackup(t, e)
	if err != nil {
		t.Fatal(err)
	}
	return e, web, owner, filepath.Base(v.Folder)
}

func TestLibraryRestore(t *testing.T) {
	e, web, owner, backup := libraryRestoreEnv(t)
	mark := len(e.run.Calls())
	v := runJob(t, web, "owner.library.restore", owner, LibraryBackupArgs{OwnerID: 1, Backup: backup})
	if v.Status != state.JobSucceeded {
		t.Fatalf("restore: %+v", v)
	}
	argvs, names := helperCalls(t, e, mark, "extract")
	if len(argvs) != 1 {
		t.Fatalf("extract runs = %d", len(argvs))
	}
	got := strings.Join(argvs[0], " ")
	for _, want := range []string{"--uid=o00001",
		"transfer extract -archive - -target o00001 -replace -in-place -unwrap -max-bytes 10737418240 -dir /srv/www/lib -roots o00001 -transfer o00001-transfer"} {
		if !strings.Contains(got, want) {
			t.Errorf("extract argv lacks %q:\n%s", want, got)
		}
	}
	if !slices.Contains(names[0], "o00001/vendor/autoload.php") || slices.ContainsFunc(names[0], func(n string) bool { return !strings.HasPrefix(n, "o00001") }) {
		t.Errorf("stream = %q", names[0])
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/restorecon -RF /srv/www/lib/o00001") {
		t.Errorf("commands = %q", e.run.Commands()[mark:])
	}

	stranger := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: 2}
	wantJobError(t, runJob(t, web, "owner.library.restore", stranger, LibraryBackupArgs{OwnerID: 1, Backup: backup}), api.CodeForbidden)
	wantJobError(t, runJob(t, web, "owner.library.restore", owner, LibraryBackupArgs{OwnerID: 1, Backup: "20200101-000000"}), api.CodeNotFound)
	wantJobError(t, runJob(t, web, "owner.library.restore", owner, LibraryBackupArgs{OwnerID: 1, Backup: "../v00001"}), api.CodeInvalidArgument)
}

func TestLibraryBackupDownload(t *testing.T) {
	e, web, owner, backup := libraryRestoreEnv(t)
	mark := len(e.run.Calls())
	v := runJob(t, web, "owner.library.backup.download", owner, LibraryBackupArgs{OwnerID: 1, Backup: backup})
	if v.Status != state.JobSucceeded || !strings.Contains(string(v.Result), `"file":"backup-`+backup+`.tar.gz"`) {
		t.Fatalf("download: %+v", v)
	}
	argvs, names := helperCalls(t, e, mark, "save")
	if len(argvs) != 1 || !strings.Contains(strings.Join(argvs[0], " "), "transfer save -out o00001-transfer/backup-"+backup+".tar.gz") {
		t.Fatalf("save argv = %q", argvs)
	}
	if !slices.Contains(names[0], "files/o00001/vendor/autoload.php") || !slices.Contains(names[0], "files/o00001/") {
		t.Errorf("stream = %q", names[0])
	}
}

// A vhost's backup is never restored as a library: openBackup's checks match the manifest to
// the item.
func TestLibraryRestoreRefusesOtherManifests(t *testing.T) {
	e, web, owner, backup := libraryRestoreEnv(t)
	dir := filepath.Join(e.root, "var/backups/paddock/o00001", backup)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := transfer.ReadManifest(root, ".")
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	m.Library, m.VhostN, m.VhostID = "", 1, "v00001"
	m.Files = nil
	body, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, transfer.ManifestName), body, 0o600); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "owner.library.restore", owner, LibraryBackupArgs{OwnerID: 1, Backup: backup}), api.CodeInvalidArgument)
}

// A library's export comes back as that owner's library, on the same server here; the
// helper refills it as a restore does.
func TestLibraryExportAndImport(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := libraryRestoreEnv(t)
	root := e.client(0)
	e.now = e.now.Add(time.Minute)
	var ex ExportView
	if err := root.Await(ctx, "vhost.export", nil, "", ExportArgs{Library: "acme"}, &ex); err != nil {
		t.Fatal(err)
	}
	if ex.VhostID != "library-o00001" || ex.Files != 1 || !strings.Contains(ex.File, "/exports/library-o00001-") {
		t.Errorf("export = %+v", ex)
	}
	wantCode(t, root.Await(ctx, "vhost.export", nil, "", ExportArgs{Library: "acme", VhostID: "v00001"}, nil), api.CodeInvalidArgument)
	wantCode(t, root.Await(ctx, "vhost.export", nil, "", ExportArgs{Library: "nobody"}, nil), api.CodeNotFound)

	_, err := importCall(e, ex.File)
	wantCode(t, err, api.CodeConflict)
	if v := runJob(t, web, "owner.library.remove", owner, OwnerAccountArgs{OwnerID: 1}); v.Status != state.JobSucceeded {
		t.Fatalf("remove: %+v", v)
	}
	mark := len(e.run.Calls())
	v, err := importCall(e, ex.File)
	if err != nil {
		t.Fatal(err)
	}
	if v.Library != "o00001" || v.Owner != "acme" || v.VhostID != "" || v.Files != 1 || len(v.Notes) != 1 {
		t.Errorf("import = %+v", v)
	}
	if has, _ := e.store.HasOwnerLibrary(ctx, 1); !has {
		t.Error("the import made no library")
	}
	argvs, names := helperCalls(t, e, mark, "extract")
	if len(argvs) != 1 || !strings.Contains(strings.Join(argvs[0], " "), "-target o00001 -replace -in-place -unwrap") {
		t.Fatalf("extract argv = %q", argvs)
	}
	if !slices.Contains(names[0], "o00001/vendor/autoload.php") {
		t.Errorf("stream = %q", names[0])
	}
}

func TestLibraryImportNeedsTheAccount(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := libraryRestoreEnv(t)
	e.now = e.now.Add(time.Minute)
	var ex ExportView
	if err := e.client(0).Await(ctx, "vhost.export", nil, "", ExportArgs{Library: "acme"}, &ex); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "owner.library.remove", owner, OwnerAccountArgs{OwnerID: 1}); v.Status != state.JobSucceeded {
		t.Fatalf("remove: %+v", v)
	}
	if err := e.client(0).Await(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := importCall(e, ex.File)
	wantCode(t, err, api.CodeConflict)
	if has, _ := e.store.HasOwnerLibrary(ctx, 1); has {
		t.Error("a refused import made a library")
	}
}

// An imported vhost that read its owner's library gets the setting back once the owner here
// has a library, and a note when the library's path changed; without one, only a note.
func TestImportLibrarySetting(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := libraryEnv(t)
	if err := e.store.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "vhost.create", owner, VhostCreateArgs{OwnerID: 1, PrimaryDomain: "shop.example.com", PHPVersion: "8.3"}); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	notes, err := importLibrarySetting(ctx, e.store, e.host, "v00001", "o00009")
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "/srv/lib/o00001/") || !strings.Contains(notes[0], "/srv/lib/o00009/") {
		t.Errorf("notes = %q, %v", notes, err)
	}
	if sv, _ := e.store.GetVhost(ctx, 1); !sv.Library {
		t.Error("the Library setting is off")
	}
	if notes, err := importLibrarySetting(ctx, e.store, e.host, "v00001", "o00001"); err != nil || len(notes) != 0 {
		t.Errorf("same path: notes = %q, %v", notes, err)
	}

	if err := e.store.SetVhostLibrary(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	if err := e.store.DeleteOwnerLibrary(ctx, 1); err != nil {
		t.Fatal(err)
	}
	notes, err = importLibrarySetting(ctx, e.store, e.host, "v00001", "o00001")
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "import the library") {
		t.Errorf("no library: notes = %q, %v", notes, err)
	}
	if sv, _ := e.store.GetVhost(ctx, 1); sv.Library {
		t.Error("the setting was turned on without a library")
	}
}
