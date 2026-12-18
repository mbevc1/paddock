package state

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestBackupPlans(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	acme, _ := s.CreateOwner(ctx, "acme", multiSiteLimits())
	beta, _ := s.CreateOwner(ctx, "beta", multiSiteLimits())
	var vhosts []Vhost
	for i, o := range []Owner{acme, acme, beta} {
		v, err := s.CreateVhost(ctx, o.ID, "8.3", []string{"a.example.com", "b.example.com", "c.example.com"}[i], nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetVhostStatus(ctx, v.N, VhostActive); err != nil {
			t.Fatal(err)
		}
		vhosts = append(vhosts, v)
	}

	if plans, err := s.ListBackupPlans(ctx); err != nil || len(plans) != 0 {
		t.Fatalf("a fresh store has plans: %+v, %v", plans, err)
	}

	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	nightly := BackupPlan{Name: "nightly", Scope: ScopeAll, Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true, Enabled: true, QueuedAt: at}
	id, err := s.CreateBackupPlan(ctx, nightly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateBackupPlan(ctx, nightly); !errors.Is(err, ErrConflict) {
		t.Errorf("a second plan of the same name = %v", err)
	}
	for name, bad := range map[string]BackupPlan{
		"all with targets":   {Name: "x", Scope: ScopeAll, Targets: []int64{1}, Schedule: "daily at 03:00", Keep: 1, Files: true},
		"owners without any": {Name: "x", Scope: ScopeOwners, Schedule: "daily at 03:00", Keep: 1, Files: true},
		"nothing to back up": {Name: "x", Scope: ScopeAll, Schedule: "daily at 03:00", Keep: 1},
		"keeping none":       {Name: "x", Scope: ScopeAll, Schedule: "daily at 03:00", Keep: 0, Files: true},
		"an unknown scope":   {Name: "x", Scope: "some", Targets: []int64{1}, Schedule: "daily at 03:00", Keep: 1, Files: true},
	} {
		if _, err := s.CreateBackupPlan(ctx, bad); err == nil {
			t.Errorf("%s: created", name)
		}
	}

	got, err := s.BackupPlanByName(ctx, "nightly")
	if err != nil || got.ID != id || !got.Enabled || !got.QueuedAt.Equal(at) || got.Targets != nil {
		t.Errorf("plan = %+v, %v", got, err)
	}
	if vs, _ := s.PlanVhosts(ctx, got); len(vs) != 3 {
		t.Errorf("all vhosts = %d", len(vs))
	}

	got.Scope, got.Targets, got.Keep, got.Databases = ScopeOwners, []int64{acme.ID}, 3, false
	if err := s.UpdateBackupPlan(ctx, got); err != nil {
		t.Fatal(err)
	}
	if vs, _ := s.PlanVhosts(ctx, got); len(vs) != 2 || vs[0].OwnerID != acme.ID {
		t.Errorf("acme's vhosts = %+v", vs)
	}

	weekly := BackupPlan{Name: "weekly", Scope: ScopeVhosts, Targets: []int64{int64(vhosts[2].N), 99}, Schedule: "weekly on Sun at 04:00",
		Keep: 4, Files: true, Enabled: false, QueuedAt: at}
	wid, err := s.CreateBackupPlan(ctx, weekly)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostStatus(ctx, vhosts[2].N, VhostDeleting); err != nil {
		t.Fatal(err)
	}
	weekly.ID = wid
	if vs, _ := s.PlanVhosts(ctx, weekly); len(vs) != 0 {
		t.Errorf("a vhost being deleted and a missing one are covered: %+v", vs)
	}

	later := at.Add(15 * time.Hour)
	if err := s.SetBackupPlanQueued(ctx, wid, later); err != nil {
		t.Fatal(err)
	}
	plans, err := s.ListBackupPlans(ctx)
	if err != nil || len(plans) != 2 || plans[0].Name != "nightly" || plans[0].Keep != 3 || plans[0].Databases ||
		!slices.Equal(plans[0].Targets, []int64{acme.ID}) || plans[1].Enabled || !plans[1].QueuedAt.Equal(later) ||
		!slices.Equal(plans[1].Targets, []int64{int64(vhosts[2].N), 99}) {
		t.Errorf("plans = %+v, %v", plans, err)
	}

	if err := s.DeleteBackupPlan(ctx, wid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BackupPlanByName(ctx, "weekly"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed plan = %v", err)
	}
	var targets int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM backup_plan_targets WHERE plan_id = ?`, wid).Scan(&targets); err != nil || targets != 0 {
		t.Errorf("a removed plan kept %d targets", targets)
	}
}

func TestEnablingAPlanQueuesItAfresh(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	p := BackupPlan{Name: "nightly", Scope: ScopeAll, Schedule: "daily at 03:00", Keep: 7, Files: true, QueuedAt: at}
	id, err := s.CreateBackupPlan(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	queued := func() time.Time {
		t.Helper()
		got, err := s.BackupPlanByName(ctx, "nightly")
		if err != nil {
			t.Fatal(err)
		}
		return got.QueuedAt
	}

	enabled := at.Add(48 * time.Hour)
	p.Enabled, p.QueuedAt = true, enabled
	if err := s.UpdateBackupPlan(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got := queued(); !got.Equal(enabled) {
		t.Errorf("enabled, queued at %v, want %v", got, enabled)
	}
	for _, on := range []bool{true, false} {
		p.Enabled, p.QueuedAt = on, enabled.Add(time.Hour)
		if err := s.UpdateBackupPlan(ctx, p); err != nil {
			t.Fatal(err)
		}
		if got := queued(); !got.Equal(enabled) {
			t.Errorf("an update leaving enabled %v moved the queue time to %v", on, got)
		}
	}
	p.Enabled, p.QueuedAt = true, time.Time{}
	if err := s.UpdateBackupPlan(ctx, p); err == nil {
		t.Error("enabled a plan with no queue time")
	}
}

// A library belongs to its owner, so plans of all vhosts or of owners cover it, and plans of
// chosen vhosts or without files do not.
func TestPlanLibraries(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	acme, _ := s.CreateOwner(ctx, "acme", multiSiteLimits())
	beta, _ := s.CreateOwner(ctx, "beta", multiSiteLimits())
	gamma, _ := s.CreateOwner(ctx, "gamma", multiSiteLimits())
	for _, o := range []Owner{acme, gamma} {
		if err := s.CreateOwnerLibrary(ctx, o.ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		plan BackupPlan
		want []int64
	}{
		{"all", BackupPlan{Scope: ScopeAll, Files: true}, []int64{acme.ID, gamma.ID}},
		{"owners", BackupPlan{Scope: ScopeOwners, Targets: []int64{gamma.ID, beta.ID}, Files: true}, []int64{gamma.ID}},
		{"vhosts", BackupPlan{Scope: ScopeVhosts, Targets: []int64{1}, Files: true}, nil},
		{"databases only", BackupPlan{Scope: ScopeAll, Databases: true}, nil},
	} {
		if got, err := s.PlanLibraries(ctx, tc.plan); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: PlanLibraries = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}
