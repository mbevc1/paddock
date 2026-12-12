package ops

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	testFPM83   = "/usr/bin/setpriv --reuid=1000000001 --regid=1000000001 --clear-groups -- /opt/remi/php83/root/usr/sbin/php-fpm -t --fpm-config /etc/paddock/fpm/v00001.conf"
	reloadFPM83 = "/usr/bin/systemctl reload paddock-php83-fpm@v00001.service"
)

var raisedPHP = VhostPHPSettingsArgs{VhostID: "v00001", MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120}

// phpAdmin adds an admin with an open window: only an admin changes a vhost's PHP limits.
func phpAdmin(t *testing.T, e *env) *api.Actor {
	t.Helper()
	ctx := context.Background()
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 1, Username: "admin"}, &TOTPEnrollment{}); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "admin.window.open", nil, "", AdminWindowArgs{UserID: 1, Seconds: 3600}, nil); err != nil {
		t.Fatal(err)
	}
	return &api.Actor{UserID: 1, Role: api.RoleAdmin}
}

func TestRenderAndStateAgreeOnPHPDefaults(t *testing.T) {
	d := state.DefaultPHPSettings()
	if render.DefaultPHPSettings != (render.PHPSettings{MemoryLimitMB: d.MemoryLimitMB, UploadMaxMB: d.UploadMaxMB, MaxExecutionS: d.MaxExecutionS}) {
		t.Errorf("render defaults %+v differ from state defaults %+v", render.DefaultPHPSettings, d)
	}
}

func TestPHPSettings(t *testing.T) {
	ctx := context.Background()
	e, web, owner, mark := activeVhost(t)
	admin := phpAdmin(t, e)
	if v := runJob(t, web, "vhost.php.settings", admin, raisedPHP); v.Status != state.JobSucceeded {
		t.Fatalf("settings: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, []string{testFPM83, reloadFPM83}) {
		t.Errorf("commands: %q", got)
	}
	for _, want := range []string{"memory_limit] = 512M", "upload_max_filesize] = 64M", "post_max_size] = 64M", "max_execution_time] = 120"} {
		if !fileHas(t, e, fpmConf, want) {
			t.Errorf("FPM config lacks %q", want)
		}
	}
	if sv := vhostState(t, e); sv.PHP != (state.PHPSettings{MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120}) {
		t.Errorf("stored = %+v", sv.PHP)
	}

	var d VhostDetail
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil ||
		d.PHP != (PHPSettingsView{MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120, MemoryCapMB: 2048}) {
		t.Errorf("vhost.get PHP = %+v, %v", d.PHP, err)
	}

	tooMuch := raisedPHP
	tooMuch.MemoryLimitMB = 4096
	wantJobError(t, runJob(t, web, "vhost.php.settings", admin, tooMuch), api.CodeInvalidArgument)
}

func TestPHPSettingsRollBack(t *testing.T) {
	for _, failing := range []string{testFPM83, reloadFPM83} {
		t.Run(failing, func(t *testing.T) {
			e, web, _, mark := activeVhost(t)
			e.run.OnFunc(func(argv []string) bool { return strings.Join(argv, " ") == failing }).Fail("boom").Times(1)
			wantJobError(t, runJob(t, web, "vhost.php.settings", phpAdmin(t, e), raisedPHP), api.CodeApplyFailed)
			if !fileHas(t, e, fpmConf, "memory_limit] = 128M") {
				t.Error("FPM config not restored")
			}
			if sv := vhostState(t, e); sv.PHP != state.DefaultPHPSettings() {
				t.Errorf("stored settings changed: %+v", sv.PHP)
			}
			cmds := e.run.Commands()[mark:]
			if failing == reloadFPM83 && cmds[len(cmds)-1] != reloadFPM83 {
				t.Errorf("FPM not reloaded with the restored config: %q", cmds)
			}
		})
	}
}

func TestPHPSettingsOnSuspendedVhost(t *testing.T) {
	ctx := context.Background()
	e, web, _, mark := activeVhost(t)
	if err := e.store.SetVhostStatus(ctx, 1, state.VhostSuspended); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "vhost.php.settings", phpAdmin(t, e), raisedPHP); v.Status != state.JobSucceeded {
		t.Fatalf("settings: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, []string{testFPM83}) {
		t.Errorf("a stopped FPM master was reloaded: %q", got)
	}
}

func TestPHPMemoryFollowsALoweredOwnerLimit(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if v := runJob(t, web, "vhost.php.settings", phpAdmin(t, e), raisedPHP); v.Status != state.JobSucceeded {
		t.Fatalf("settings: %+v", v)
	}
	l := multiSiteLimits()
	l.MemoryMaxMB = 256
	if err := e.store.SetLimits(ctx, owner.OwnerID, l); err != nil {
		t.Fatal(err)
	}
	sv := vhostState(t, e)
	v, err := renderedVhost(ctx, e.store, sv)
	if err != nil || v.PHPSettings().MemoryLimitMB != 256 {
		t.Errorf("rendered memory limit = %d, %v; want the owner's 256", v.PHPSettings().MemoryLimitMB, err)
	}
}

// Owners see their vhosts' PHP limits but only an admin, not acting as an owner and through the
// admin gate, changes them.
func TestOnlyAnAdminChangesPHPLimits(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	wantJobError(t, runJob(t, web, "vhost.php.settings", owner, raisedPHP), api.CodeForbidden)
	impersonated := &api.Actor{UserID: 1, Role: api.RoleOwner, OwnerID: owner.OwnerID, ImpersonatedBy: 1}
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 1, Username: "admin"}, &TOTPEnrollment{}); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "vhost.php.settings", impersonated, raisedPHP), api.CodeForbidden)
	var job api.JobResult
	wantCode(t, web.Call(ctx, "vhost.php.settings", &api.Actor{UserID: 1, Role: api.RoleAdmin}, "", raisedPHP, &job), api.CodeTOTPRequired)
	if sv := vhostState(t, e); sv.PHP != state.DefaultPHPSettings() {
		t.Errorf("limits changed: %+v", sv.PHP)
	}
	var d VhostDetail
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil || d.PHP.MemoryLimitMB != 128 {
		t.Errorf("the owner cannot read the limits: %+v, %v", d.PHP, err)
	}
}
