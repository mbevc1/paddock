package ops

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func nightlyArgs() BackupPlanArgs {
	return BackupPlanArgs{Name: "nightly", Schedule: "daily at 03:00", Keep: 2, Files: true, Databases: true, Enabled: true}
}

func TestBackupPlanOps(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	root := e.client(0)
	plans := func() []BackupPlanView {
		t.Helper()
		var out []BackupPlanView
		if err := root.Call(ctx, "backup.plans", nil, "", struct{}{}, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := plans(); len(got) != 0 {
		t.Fatalf("a fresh agent has plans: %+v", got)
	}

	add := nightlyArgs()
	add.Owners = []string{"acme"}
	if err := root.Call(ctx, "backup.plan.add", nil, "", add, nil); err != nil {
		t.Fatal(err)
	}
	got := plans()
	if len(got) != 1 || got[0].Name != "nightly" || got[0].Owners[0] != "acme" || got[0].Schedule != "daily at 03:00" ||
		!got[0].LastDue.Equal(e.now) {
		t.Errorf("plans = %+v", got)
	}
	wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", add, nil), api.CodeConflict)

	edit := nightlyArgs()
	edit.Vhosts, edit.Keep, edit.Databases, edit.Schedule = []string{"v00001"}, 5, false, "weekly on Sun at 04:00"
	if err := root.Call(ctx, "backup.plan.edit", nil, "", edit, nil); err != nil {
		t.Fatal(err)
	}
	if got := plans(); len(got) != 1 || got[0].Vhosts[0] != "v00001" || got[0].Owners != nil || got[0].Keep != 5 || got[0].Databases {
		t.Errorf("edited = %+v", got)
	}

	for name, bad := range map[string]func(*BackupPlanArgs){
		"name":            func(a *BackupPlanArgs) { a.Name = "with space" },
		"schedule":        func(a *BackupPlanArgs) { a.Schedule = "nightly" },
		"keep none":       func(a *BackupPlanArgs) { a.Keep = 0 },
		"keep too many":   func(a *BackupPlanArgs) { a.Keep = 400 },
		"nothing":         func(a *BackupPlanArgs) { a.Files, a.Databases = false, false },
		"owners and more": func(a *BackupPlanArgs) { a.Owners, a.Vhosts = []string{"acme"}, []string{"v00001"} },
		"bad vhost":       func(a *BackupPlanArgs) { a.Vhosts = []string{"../x"} },
	} {
		a := nightlyArgs()
		a.Name = "other"
		bad(&a)
		wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", a, nil), api.CodeInvalidArgument)
		_ = name
	}
	for _, missing := range []func(*BackupPlanArgs){
		func(a *BackupPlanArgs) { a.Owners = []string{"nobody"} },
		func(a *BackupPlanArgs) { a.Vhosts = []string{"v00099"} },
	} {
		a := nightlyArgs()
		a.Name = "other"
		missing(&a)
		wantCode(t, root.Call(ctx, "backup.plan.add", nil, "", a, nil), api.CodeNotFound)
	}
	unknown := nightlyArgs()
	unknown.Name = "monthly"
	wantCode(t, root.Call(ctx, "backup.plan.edit", nil, "", unknown, nil), api.CodeNotFound)
	wantCode(t, root.Call(ctx, "backup.plan.remove", nil, "", BackupPlanNameArgs{Name: "monthly"}, nil), api.CodeNotFound)
	wantCode(t, root.Call(ctx, "backup.plan.set", nil, "", BackupPlanSetArgs{Name: "monthly"}, nil), api.CodeNotFound)
	wantCode(t, web.Call(ctx, "backup.plan.set", nil, "", BackupPlanSetArgs{Name: "nightly"}, nil), api.CodeInvalidArgument)
	if err := root.Call(ctx, "backup.plan.set", nil, "", BackupPlanSetArgs{Name: "nightly"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := plans(); got[0].Enabled || !got[0].Next.IsZero() || got[0].Keep != 5 || got[0].Vhosts[0] != "v00001" {
		t.Errorf("disabled = %+v", got)
	}
	wantCode(t, web.Call(ctx, "backup.plans", nil, "", struct{}{}, nil), api.CodeInvalidArgument)
	wantCode(t, web.Call(ctx, "backup.plan.add", nil, "", nightlyArgs(), nil), api.CodeInvalidArgument)

	if err := root.Call(ctx, "backup.plan.remove", nil, "", BackupPlanNameArgs{Name: "nightly"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := plans(); len(got) != 0 {
		t.Errorf("after remove = %+v", got)
	}
}

func TestNoPlanNoBackup(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	e.host.Zone = time.UTC
	for range 3 {
		if err := RunDuePlans(ctx, e.store, e.host, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(24 * time.Hour)
	}
	if all, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(all) != 0 {
		t.Errorf("backups without a plan: %+v", all)
	}
}

func TestRunDuePlans(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	e.host.Zone = time.UTC
	log := slog.New(slog.DiscardHandler)
	// due runs the due plans and counts the backups started now; retention may remove others.
	due := func() int {
		t.Helper()
		if err := RunDuePlans(ctx, e.store, e.host, log); err != nil {
			t.Fatal(err)
		}
		all, _ := e.store.ListBackups(ctx, state.VhostItem(1))
		n := 0
		for _, b := range all {
			if b.StartedAt.Equal(e.now) {
				n++
			}
		}
		return n
	}

	// Added at 12:00, a 03:00 plan first runs the next night.
	if err := e.client(0).Call(ctx, "backup.plan.add", nil, "", nightlyArgs(), nil); err != nil {
		t.Fatal(err)
	}
	if n := due(); n != 0 {
		t.Fatalf("ran %d backups on the day it was added", n)
	}
	e.now = time.Date(2026, 11, 18, 3, 0, 30, 0, time.UTC)
	if n := due(); n != 1 {
		t.Fatalf("ran %d backups at 03:00", n)
	}
	e.now = e.now.Add(20 * time.Second)
	if n := due(); n != 0 {
		t.Errorf("ran %d more in the same minute", n)
	}
	plan, _ := e.store.BackupPlanByName(ctx, "nightly")
	if all, _ := e.store.ListBackups(ctx, state.VhostItem(1)); all[0].PlanID != plan.ID {
		t.Errorf("backup by plan %d, want %d", all[0].PlanID, plan.ID)
	}

	// Two nights missed: one run catches up, not two.
	e.now = time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Errorf("ran %d backups after missed nights", n)
	}
	e.now = time.Date(2026, 11, 22, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Fatalf("ran %d backups the next night", n)
	}
	if kept, _ := e.store.KeptBackups(ctx, state.VhostItem(1), plan.ID); len(kept) != 2 {
		t.Errorf("the plan keeps %d, want 2", len(kept))
	}

	// A backup by hand is not the plan's to remove.
	e.now = e.now.Add(time.Hour)
	if _, err := runBackup(t, e); err != nil {
		t.Fatal(err)
	}
	e.now = time.Date(2026, 11, 23, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Fatal("the plan did not run")
	}
	if kept, _ := e.store.KeptBackups(ctx, state.VhostItem(1), 0); len(kept) != 1 {
		t.Errorf("the plan removed a backup made by hand")
	}

	off := nightlyArgs()
	off.Enabled = false
	if err := e.client(0).Call(ctx, "backup.plan.edit", nil, "", off, nil); err != nil {
		t.Fatal(err)
	}
	e.now = time.Date(2026, 11, 24, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 0 {
		t.Errorf("a disabled plan ran %d backups", n)
	}

	var run BackupPlanRun
	if err := e.client(0).Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "nightly"}, &run); err != nil {
		t.Fatal(err)
	}
	if len(run.Backups) != 1 || run.Backups[0].VhostID != "v00001" || len(run.Failed) != 0 {
		t.Errorf("run now = %+v", run)
	}

	// Turned back on, a plan runs from its next due time, not for nights missed while off.
	setPlan := func(on bool) {
		t.Helper()
		if err := e.client(0).Call(ctx, "backup.plan.set", nil, "", BackupPlanSetArgs{Name: "nightly", Enabled: on}, nil); err != nil {
			t.Fatal(err)
		}
	}
	e.now = time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	setPlan(true)
	if n := due(); n != 0 {
		t.Errorf("a plan turned on ran %d backups for a night it was off", n)
	}
	e.now = time.Date(2026, 11, 26, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Errorf("a plan turned on ran %d backups the next night", n)
	}
	setPlan(true)
	e.now = time.Date(2026, 11, 27, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Errorf("turning on a plan already on skipped a night: %d backups", n)
	}
	setPlan(false)
	e.now = time.Date(2026, 11, 28, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 0 {
		t.Errorf("a plan turned off ran %d backups", n)
	}

	// The edit form turning a plan on does the same.
	e.now = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	if err := e.client(0).Call(ctx, "backup.plan.edit", nil, "", nightlyArgs(), nil); err != nil {
		t.Fatal(err)
	}
	if n := due(); n != 0 {
		t.Errorf("a plan turned on by an edit ran %d backups for a night it was off", n)
	}
	e.now = time.Date(2026, 11, 29, 3, 5, 0, 0, time.UTC)
	if n := due(); n != 1 {
		t.Errorf("a plan turned on by an edit ran %d backups the next night", n)
	}
}

func TestPlanContents(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	root := e.client(0)
	files := nightlyArgs()
	files.Name, files.Databases = "files", false
	dbs := nightlyArgs()
	dbs.Name, dbs.Files = "dbs", false
	for _, a := range []BackupPlanArgs{files, dbs} {
		if err := root.Call(ctx, "backup.plan.add", nil, "", a, nil); err != nil {
			t.Fatal(err)
		}
	}
	loc := filepath.Join(e.root, "var/backups/paddock")
	run := func(name string) BackupView {
		t.Helper()
		var r BackupPlanRun
		if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: name}, &r); err != nil || len(r.Backups) != 1 {
			t.Fatalf("run %s = %+v, %v", name, r, err)
		}
		e.now = e.now.Add(time.Minute)
		return r.Backups[0]
	}
	f := run("files")
	if _, err := os.Stat(filepath.Join(loc, f.Folder, "db")); !os.IsNotExist(err) {
		t.Error("a files-only backup holds dumps")
	}
	d := run("dbs")
	if _, err := os.Stat(filepath.Join(loc, d.Folder, "files")); !os.IsNotExist(err) || d.Files != 0 {
		t.Error("a databases-only backup holds files")
	}
	if _, err := os.Stat(filepath.Join(loc, d.Folder, "db/v00001_app.sql.gz")); err != nil {
		t.Error(err)
	}
	if again := run("files"); again.Linked != again.Files || again.Files == 0 {
		t.Errorf("a files backup after a databases-only one = %+v, want every file linked", again)
	}
	if all, _ := e.store.ListBackups(ctx, state.VhostItem(1)); len(all) != 3 || all[0].Result != state.BackupOK {
		t.Errorf("records = %+v", all)
	}
}
