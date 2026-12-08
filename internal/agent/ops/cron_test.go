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

const (
	cronService = "etc/systemd/system/paddock-cron-v00001-1.service"
	cronTimer   = "etc/systemd/system/paddock-cron-v00001-1.timer"
)

func wpCron() CronJobArgs {
	return CronJobArgs{VhostID: "v00001", Schedule: "every 5m", Script: "public/wp-cron.php", Enabled: true}
}

func since(e *env, mark int) []string { return e.run.Commands()[mark:] }

func TestCronCreate(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}
	if !fileExists(e, cronService) || !fileExists(e, cronTimer) {
		t.Fatal("the job's units were not written")
	}
	cmds := since(e, mark)
	if !slices.Contains(cmds, "/usr/bin/systemctl daemon-reload") ||
		!slices.Contains(cmds, "/usr/bin/systemctl enable --now paddock-cron-v00001-1.timer") {
		t.Errorf("creating a job ran %q", cmds)
	}
	jobs, err := e.store.ListCronJobs(ctx, 1)
	if err != nil || len(jobs) != 1 || jobs[0].Schedule != "every 5m" || !jobs[0].Enabled {
		t.Errorf("jobs = %+v, %v", jobs, err)
	}

	for name, args := range map[string]CronJobArgs{
		"schedule": {VhostID: "v00001", Schedule: "*:0/5", Script: "x.php"},
		"script":   {VhostID: "v00001", Schedule: "every 5m", Script: "../v00002/x.php"},
		"argument": {VhostID: "v00001", Schedule: "every 5m", Script: "x.php", Args: []string{"$(id)"}},
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, web.Call(ctx, "cron.create", owner, "", args, nil), api.CodeInvalidArgument)
		})
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	wantCode(t, web.Call(ctx, "cron.create", other, "", wpCron(), nil), api.CodeNotFound)

	l, _ := e.store.GetLimits(ctx, owner.OwnerID)
	l.MaxCronJobs = 1
	if err := e.store.SetLimits(ctx, owner.OwnerID, l); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "cron.create", owner, "", wpCron(), nil), api.CodeLimitExceeded)
}

func TestCronCreateRollsBack(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	e.run.OnCall(func(c system.Call) bool {
		return slices.Equal(c.Argv, []string{systemctl, "enable", "--now", "paddock-cron-v00001-1.timer"})
	}).
		Return(system.Result{}, errors.New("boom"))
	wantCode(t, web.Call(ctx, "cron.create", owner, "", wpCron(), nil), api.CodeApplyFailed)
	if jobs, _ := e.store.ListCronJobs(ctx, 1); len(jobs) != 0 {
		t.Errorf("a job that failed to apply is still recorded: %+v", jobs)
	}
	if fileExists(e, cronService) || fileExists(e, cronTimer) {
		t.Error("the failed job's units are still there")
	}
}

func TestCronUpdateAndDelete(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}
	paused := wpCron()
	paused.JobID, paused.Enabled, paused.Schedule = 1, false, "daily at 03:30"
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "cron.update", owner, "", paused, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(since(e, mark), "/usr/bin/systemctl disable --now paddock-cron-v00001-1.timer") {
		t.Errorf("pausing ran %q", since(e, mark))
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, cronTimer)); !strings.Contains(string(b), "OnCalendar=*-*-* 03:30:00") {
		t.Errorf("timer after the update:\n%s", b)
	}
	if j, _ := e.store.GetCronJob(ctx, 1); j.Enabled || j.Schedule != "daily at 03:30" {
		t.Errorf("job after the update = %+v", j)
	}
	paused.JobID = 7
	wantCode(t, web.Call(ctx, "cron.update", owner, "", paused, nil), api.CodeNotFound)

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "cron.delete", owner, "", CronJobRef{VhostID: "v00001", JobID: 1}, nil); err != nil {
		t.Fatal(err)
	}
	cmds := since(e, mark)
	for _, want := range []string{"/usr/bin/systemctl disable --now paddock-cron-v00001-1.timer", "/usr/bin/systemctl stop paddock-cron-v00001-1.service", "/usr/bin/systemctl daemon-reload"} {
		if !slices.Contains(cmds, want) {
			t.Errorf("deleting ran %q, missing %q", cmds, want)
		}
	}
	if fileExists(e, cronService) || fileExists(e, cronTimer) {
		t.Error("the deleted job's units are still there")
	}
	if _, err := e.store.GetCronJob(ctx, 1); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("deleted job: %v", err)
	}
}

func TestCronRunListAndLog(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}
	ref := CronJobRef{VhostID: "v00001", JobID: 1}
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "cron.run", owner, "", ref, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(since(e, mark), "/usr/bin/systemctl start --no-block paddock-cron-v00001-1.service") {
		t.Errorf("run now ran %q", since(e, mark))
	}

	e.run.OnCall(func(c system.Call) bool { return len(c.Argv) > 1 && c.Argv[1] == "show" }).
		Return(system.Result{Stdout: []byte("Id=paddock-cron-v00001-1.timer\nLastTriggerUSec=@1764500000\nNextElapseUSecRealtime=@1764500300\n\n" +
			"Id=paddock-cron-v00001-1.service\nActiveState=inactive\nResult=exit-code\nExecMainStatus=255\n")}, nil)
	var jobs []CronJobView
	if err := web.Call(ctx, "cron.list", owner, "", VhostIDArgs{VhostID: "v00001"}, &jobs); err != nil {
		t.Fatal(err)
	}
	want := CronJobView{ID: 1, Schedule: "every 5m", Script: "public/wp-cron.php", Args: []string{}, Enabled: true,
		LastRun: time.Unix(1764500000, 0).UTC(), NextRun: time.Unix(1764500300, 0).UTC(), LastResult: "exit-code", ExitStatus: 255}
	if len(jobs) != 1 || !jobs[0].LastRun.Equal(want.LastRun) || !jobs[0].NextRun.Equal(want.NextRun) ||
		jobs[0].LastResult != want.LastResult || jobs[0].ExitStatus != 255 || jobs[0].Running || jobs[0].Script != want.Script {
		t.Errorf("cron.list = %+v", jobs)
	}

	e.run.OnCall(func(c system.Call) bool { return c.Argv[0] == journalctl }).
		Return(system.Result{Stdout: []byte("2026-11-30T10:00:00+0000 host paddock-cron-v00001-1[1]: done\n" + strings.Repeat("x", 600) + "\n")}, nil)
	var log CronLogView
	if err := web.Call(ctx, "cron.log", owner, "", ref, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Lines) != 2 || !strings.HasSuffix(log.Lines[0], "done") || len(log.Lines[1]) != maxLogLine+3 {
		t.Errorf("cron.log = %q", log.Lines)
	}
	wantCode(t, web.Call(ctx, "cron.log", owner, "", CronJobRef{VhostID: "v00001", JobID: 9}, nil), api.CodeNotFound)
}

// A job that has not run has no journal entries, which systemd 252 reports as a silent exit 1.
func TestCronLogOfAJobThatNeverRan(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}
	ref := CronJobRef{VhostID: "v00001", JobID: 1}
	e.run.OnCall(func(c system.Call) bool { return c.Argv[0] == journalctl }).Fail("")
	var log CronLogView
	if err := web.Call(ctx, "cron.log", owner, "", ref, &log); err != nil || len(log.Lines) != 0 || log.Cursor != "" {
		t.Errorf("cron.log = %+v, %v", log, err)
	}
	var follow LogFollow
	if err := web.Call(ctx, "cron.log.follow", owner, "", CronLogFollowArgs{CronJobRef: ref}, &follow); err != nil || len(follow.Lines) != 0 || follow.Rotated {
		t.Errorf("cron.log.follow = %+v, %v", follow, err)
	}
}

func TestCronFollowsTheVhost(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}

	mark := len(e.run.Calls())
	if v := runJob(t, web, "vhost.disable", owner, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	cmds := since(e, mark)
	if !slices.Contains(cmds, "/usr/bin/systemctl disable --now paddock-cron-v00001-1.timer") ||
		!slices.Contains(cmds, "/usr/bin/systemctl stop paddock-cron-v00001-1.service") {
		t.Errorf("disabling the vhost ran %q", cmds)
	}
	wantCode(t, web.Call(ctx, "cron.run", owner, "", CronJobRef{VhostID: "v00001", JobID: 1}, nil), api.CodeConflict)

	mark = len(e.run.Calls())
	if v := runJob(t, web, "vhost.enable", owner, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	if !slices.Contains(since(e, mark), "/usr/bin/systemctl enable --now paddock-cron-v00001-1.timer") {
		t.Errorf("enabling the vhost ran %q", since(e, mark))
	}

	if v := runJob(t, web, "vhost.php.switch", owner, VhostPHPSwitchArgs{VhostID: "v00001", Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Fatalf("switch: %+v", v)
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, cronService)); !strings.Contains(string(b), "/opt/remi/php84/root/usr/bin/php ") {
		t.Errorf("the job did not move to PHP 8.4:\n%s", b)
	}

	if err := os.Remove(filepath.Join(e.root, cronTimer)); err != nil {
		t.Fatal(err)
	}
	if res, err := Reconcile(ctx, e.store, e.host); err != nil || len(res.Errors) != 0 || !fileExists(e, cronTimer) {
		t.Errorf("reconcile did not restore the timer: %+v, %v", res, err)
	}

	if v := runJob(t, web, "vhost.delete", owner, VhostDeleteArgs{VhostID: "v00001", Confirm: "shop.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v)
	}
	if fileExists(e, cronService) || fileExists(e, cronTimer) {
		t.Error("the deleted vhost's cron units are still there")
	}
}

func TestCronLogFollow(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(ctx, "cron.create", owner, "", wpCron(), nil); err != nil {
		t.Fatal(err)
	}
	ref := CronJobRef{VhostID: "v00001", JobID: 1}
	const c1 = "s=06ebf3358c23468d;i=3;b=0123456789abcdef;m=f4243;t=644cdabe28ec0;x=dc771fd2"
	const c2 = "s=06ebf3358c23468d;i=5;b=0123456789abcdef;m=f4245;t=644cdac011340;x=837c32e7"
	isJournal := func(c system.Call) bool { return c.Argv[0] == journalctl }
	after := func(c system.Call) string {
		for _, a := range c.Argv {
			if v, ok := strings.CutPrefix(a, "--after-cursor="); ok {
				return v
			}
		}
		return ""
	}
	e.run.OnCall(func(c system.Call) bool { return isJournal(c) && after(c) == "" }).
		Return(system.Result{Stdout: []byte("2026-11-30T10:00:00+0000 host php[1]: three\n-- cursor: " + c1 + "\n")}, nil).Times(1)
	var log CronLogView
	if err := web.Call(ctx, "cron.log", owner, "", ref, &log); err != nil || log.Cursor != c1 || len(log.Lines) != 1 {
		t.Fatalf("cron.log = %+v, %v", log, err)
	}
	audited, _ := e.store.CountAudit(ctx)

	e.run.OnCall(func(c system.Call) bool { return isJournal(c) && after(c) == c1 }).
		Return(system.Result{Stdout: []byte("2026-11-30T10:00:01+0000 host php[1]: four\n2026-11-30T10:00:02+0000 host php[1]: five\n-- cursor: " + c2 + "\n")}, nil)
	var got LogFollow
	follow := CronLogFollowArgs{CronJobRef: ref, Cursor: c1}
	if err := web.Call(ctx, "cron.log.follow", owner, "", follow, &got); err != nil || got.Cursor != c2 || len(got.Lines) != 2 ||
		!strings.HasSuffix(got.Lines[1], "five") || got.Rotated {
		t.Errorf("follow = %+v, %v", got, err)
	}
	last := e.run.Calls()[len(e.run.Calls())-1].Argv
	if !slices.Contains(last, "--lines=200") || !slices.Contains(last, "--show-cursor") || !slices.Contains(last, "--unit=paddock-cron-v00001-1.service") {
		t.Errorf("follow ran %q", last)
	}

	// systemd before 255 prints no cursor when nothing is new, so the old one stays.
	e.run.OnCall(func(c system.Call) bool { return isJournal(c) && after(c) == c2 }).Return(system.Result{}, nil).Times(1)
	follow.Cursor = c2
	if err := web.Call(ctx, "cron.log.follow", owner, "", follow, &got); err != nil || got.Cursor != c2 || len(got.Lines) != 0 {
		t.Errorf("nothing new = %+v, %v", got, err)
	}

	e.run.OnCall(func(c system.Call) bool { return isJournal(c) && after(c) == c2 }).Fail("Failed to seek to cursor: Invalid argument").Times(1)
	e.run.OnCall(func(c system.Call) bool { return isJournal(c) && after(c) == "" }).
		Return(system.Result{Stdout: []byte("2026-11-30T10:05:00+0000 host php[1]: later\n-- cursor: " + c1 + "\n")}, nil).Times(1)
	if err := web.Call(ctx, "cron.log.follow", owner, "", follow, &got); err != nil || !got.Rotated || got.Cursor != c1 || len(got.Lines) != 1 {
		t.Errorf("a cursor the journal lost = %+v, %v", got, err)
	}

	for _, bad := range []string{"--lines=1", "s=xyz", "s=ab;i=1 --since=x", strings.Repeat("s=ab;", 20) + "i=1"} {
		follow.Cursor = bad
		wantCode(t, web.Call(ctx, "cron.log.follow", owner, "", follow, nil), api.CodeInvalidArgument)
	}
	follow.Cursor = c1
	wantCode(t, web.Call(ctx, "cron.log.follow", owner, "", CronLogFollowArgs{CronJobRef: CronJobRef{VhostID: "v00001", JobID: 9}, Cursor: c1}, nil), api.CodeNotFound)
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "cron.log.follow", stranger, "", follow, nil), api.CodeNotFound)

	e.run.OnCall(isJournal).Fail("journal broken")
	follow.Cursor = ""
	if err := web.Call(ctx, "cron.log.follow", owner, "", follow, nil); api.AsError(err) == nil || api.AsError(err).Code == api.CodeApplyFailed {
		t.Errorf("a failed read = %v; want an error other than apply_failed", err)
	}
	if n, _ := e.store.CountAudit(ctx); n != audited {
		t.Errorf("follows left %d audit entries", n-audited)
	}
	wantCode(t, web.Call(ctx, "cron.log.follow.start", owner, "", follow, nil), api.CodeInternal)
	if entries, err := e.store.ListAudit(ctx, 0, 0, 1); err != nil || len(entries) != 1 || entries[0].Op != "cron.log.follow.start" {
		t.Errorf("the start read was not audited: %+v, %v", entries, err)
	}
	if events, err := e.store.ListEvents(ctx, 0, 100); err == nil {
		for _, ev := range events {
			if ev.Kind == state.EventApplyFailed {
				t.Errorf("a follow raised %+v", ev)
			}
		}
	}
}
