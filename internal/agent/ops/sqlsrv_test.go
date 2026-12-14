package ops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/platform"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const (
	rpmQuery       = "/usr/bin/rpm -q --quiet "
	driverPkg      = platform.ODBCDriverPackage
	sqlsrv83       = "php83-php-sqlsrv"
	sqlsrv84       = "php84-php-sqlsrv"
	repoquery83    = "/usr/bin/dnf -q repoquery --available --latest-limit=1 " + sqlsrv83
	repoquery84    = "/usr/bin/dnf -q repoquery --available --latest-limit=1 " + sqlsrv84
	dnfInstallPfx  = "/usr/bin/dnf -y install "
	dnfRemovePfx   = "/usr/bin/dnf -y remove "
	rpmImportMSKey = "/usr/bin/rpm --import " + platform.MicrosoftKeyFile
)

// sqlsrvEnv has PHP 8.3 and 8.4 recorded, neither with sqlsrv; Remi has a package for 8.3 only.
func sqlsrvEnv(t *testing.T) (*env, *agent.Client, *api.Actor) {
	t.Helper()
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	for _, v := range []string{"8.3", "8.4"} {
		if err := e.store.AddPHPVersion(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	e.run.On("/usr/bin/rpm", "-q", "--quiet", driverPkg).Fail("package " + driverPkg + " is not installed")
	e.run.On("/usr/bin/rpm", "-q", "--quiet", sqlsrv83).Fail("package " + sqlsrv83 + " is not installed")
	e.run.On("/usr/bin/rpm", "-q", "--quiet", sqlsrv84).Fail("package " + sqlsrv84 + " is not installed")
	e.run.On("/usr/bin/dnf", "-q", "repoquery", "--available", "--latest-limit=1", sqlsrv83).
		Return(system.Result{Stdout: []byte(sqlsrv83 + "-0:5.13.3-1.x86_64\n")}, nil)
	return e, web, admin
}

func fileIn(t *testing.T, e *env, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, path))
	if err != nil {
		return nil
	}
	return b
}

func TestSQLSrvOnNeedsTheLicenseAccepted(t *testing.T) {
	e, web, admin := sqlsrvEnv(t)
	wantJobError(t, runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: true}), api.CodeInvalidArgument)
	if len(e.run.Calls()) != 0 || fileIn(t, e, platform.MicrosoftRepoFile) != nil {
		t.Error("turning support on without the license changed the host")
	}
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: 1}
	wantCode(t, web.Call(context.Background(), "php.sqlsrv.set", owner, "", SQLSrvArgs{Enabled: true, AcceptEULA: true}, nil), api.CodeForbidden)
}

func TestSQLSrvOnInstallsForEveryVersion(t *testing.T) {
	ctx := context.Background()
	e, web, admin := sqlsrvEnv(t)
	if v := runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: true, AcceptEULA: true}); v.Status != state.JobSucceeded {
		t.Fatalf("job = %+v", v)
	}
	want := []string{
		rpmImportMSKey,
		rpmQuery + driverPkg, dnfInstallPfx + driverPkg,
		rpmQuery + sqlsrv83, repoquery83, dnfInstallPfx + sqlsrv83,
		rpmQuery + sqlsrv84, repoquery84,
	}
	if got := e.run.Commands(); !slices.Equal(got, want) {
		t.Errorf("commands:\n got %q\nwant %q", got, want)
	}
	for _, c := range e.run.Calls() {
		eula := slices.Contains(c.Env, "ACCEPT_EULA=Y")
		if driver := slices.Equal(c.Argv, []string{"/usr/bin/dnf", "-y", "install", driverPkg}); driver != eula {
			t.Errorf("%q has ACCEPT_EULA=Y %v", c.Argv, eula)
		}
	}
	if got := fileIn(t, e, platform.MicrosoftKeyFile); !bytes.Equal(got, platform.MicrosoftKey) {
		t.Error("Microsoft's key was not written as Paddock ships it")
	}
	if got := fileIn(t, e, platform.MicrosoftRepoFile); !bytes.Contains(got, []byte("gpgkey=file://"+platform.MicrosoftKeyFile)) {
		t.Errorf("repo file = %q", got)
	}
	s, err := e.store.GetSQLSrv(ctx)
	if err != nil || !s.Enabled || s.AcceptedBy != 1 || s.AcceptedAt.IsZero() {
		t.Errorf("setting = %+v, %v", s, err)
	}
	if m, _ := e.store.PHPSQLSrv(ctx); !m["8.3"] || m["8.4"] {
		t.Errorf("per version = %v; want 8.3 only, since Remi has no package for 8.4", m)
	}
	entries, err := e.store.ListAudit(ctx, 0, 0, 5)
	if err != nil || !slices.ContainsFunc(entries, func(en state.AuditEntry) bool {
		return en.Op == "php.sqlsrv.set" && bytes.Contains([]byte(en.Args), []byte(`"accept_eula":true`))
	}) {
		t.Errorf("no audit entry records the license accepted: %+v, %v", entries, err)
	}
}

// A failure before the driver is in leaves the host as it was.
func TestSQLSrvOnRollsBack(t *testing.T) {
	ctx := context.Background()
	e, web, admin := sqlsrvEnv(t)
	e.run.On("/usr/bin/dnf", "-y", "install", driverPkg).Fail("Error: Failed to download metadata for repo 'paddock-microsoft'")
	wantJobError(t, runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: true, AcceptEULA: true}), api.CodeApplyFailed)
	if fileIn(t, e, platform.MicrosoftRepoFile) != nil || fileIn(t, e, platform.MicrosoftKeyFile) != nil {
		t.Error("a failed install left Microsoft's repository behind")
	}
	if s, _ := e.store.GetSQLSrv(ctx); s.Enabled {
		t.Error("support is recorded on although the driver did not install")
	}
}

func TestSQLSrvOffRemovesEverything(t *testing.T) {
	ctx := context.Background()
	e, web, admin := sqlsrvEnv(t)
	if v := runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: true, AcceptEULA: true}); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	if v := runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: false}); v.Status != state.JobSucceeded {
		t.Fatalf("off: %+v", v)
	}
	if fileIn(t, e, platform.MicrosoftRepoFile) != nil || fileIn(t, e, platform.MicrosoftKeyFile) != nil {
		t.Error("turning support off left Microsoft's repository behind")
	}
	if s, _ := e.store.GetSQLSrv(ctx); s.Enabled || s.AcceptedBy != 1 {
		t.Errorf("setting after off = %+v; want off with the acceptance kept", s)
	}
	if m, _ := e.store.PHPSQLSrv(ctx); m["8.3"] || m["8.4"] {
		t.Errorf("per version after off = %v", m)
	}
}

func TestSQLSrvOffRemovesInstalledPackages(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	if err := e.store.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetPHPSQLSrv(ctx, "8.3", true); err != nil {
		t.Fatal(err)
	}
	if err := e.store.EnableSQLSrv(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "php.sqlsrv.set", admin, SQLSrvArgs{Enabled: false}); v.Status != state.JobSucceeded {
		t.Fatalf("off: %+v", v)
	}
	want := []string{rpmQuery + sqlsrv83, dnfRemovePfx + sqlsrv83, rpmQuery + driverPkg, dnfRemovePfx + driverPkg}
	if got := e.run.Commands(); !slices.Equal(got, want) {
		t.Errorf("commands:\n got %q\nwant %q", got, want)
	}
}

// A PHP version installed while support is on gets sqlsrv too.
func TestPHPInstallAddsSQLSrvWhenOn(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	if err := e.store.EnableSQLSrv(ctx, 1); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/bin/rpm", "-q", "--quiet", sqlsrv84).Fail("package " + sqlsrv84 + " is not installed")
	e.run.On("/usr/bin/dnf", "-q", "repoquery", "--available", "--latest-limit=1", sqlsrv84).
		Return(system.Result{Stdout: []byte(sqlsrv84 + "-0:5.14.0-1.x86_64\n")}, nil)
	if v := runJob(t, web, "php.version.install", admin, PHPVersionArgs{Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Fatalf("job = %+v", v)
	}
	if !slices.Contains(e.run.Commands(), dnfInstallPfx+sqlsrv84) {
		t.Errorf("commands = %q; want %s installed", e.run.Commands(), sqlsrv84)
	}
	if m, _ := e.store.PHPSQLSrv(ctx); !m["8.4"] {
		t.Errorf("per version = %v", m)
	}
}

func TestVhostDetailShowsSQLSrv(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	var d VhostDetail
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil || d.SQLSrv {
		t.Fatalf("before = %+v, %v", d.SQLSrv, err)
	}
	if err := e.store.SetPHPSQLSrv(ctx, "8.3", true); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil || !d.SQLSrv {
		t.Errorf("after = %+v, %v", d.SQLSrv, err)
	}
}
