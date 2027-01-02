package ops

import (
	"context"
	"fmt"
	"io/fs"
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
)

const (
	// appSecret is stored under a name the audit log does not hide by default.
	appSecret  = "s3cret-epp"
	appUnit    = "paddock-app-v00001.service"
	appUnitRel = "etc/systemd/system/" + appUnit
	appEnvRel  = "etc/paddock/apps/v00001.env"
	appUID     = 1000000001
)

// appHost fakes what an app's tests need of the host: open ports and SELinux.
type appHost struct {
	*env
	web          *agent.Client
	owner, admin *api.Actor
	o            state.Owner
	// open maps a listening port to its user.
	open map[int]int
}

func appEnv(t *testing.T) *appHost {
	t.Helper()
	e, web, owner, o := vhostEnv(t)
	h := &appHost{env: e, web: web, owner: owner, o: o, admin: adminSession(t, e, web), open: map[int]int{}}
	e.host.AppStartTimeout = 20 * time.Millisecond
	e.host.Proc = func(name string) ([]byte, error) {
		if name != "net/tcp" {
			return nil, fs.ErrNotExist
		}
		out := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
		for port, uid := range h.open {
			out += fmt.Sprintf("   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d 0 1 1 0 100 0 0 10 0\n", port, uid)
		}
		return []byte(out), nil
	}
	path := filepath.Join(e.root, selinuxEnforce)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, "check") && slices.Contains(argv, "-program") }).
		Return(system.Result{Stdout: []byte(`{}`)}, nil)
	return h
}

func value(s string) *string { return &s }

func appCreateArgs(o state.Owner) VhostCreateArgs {
	return VhostCreateArgs{OwnerID: o.ID, PrimaryDomain: "epp.example.com", App: &AppArgs{Program: "epp/server", Port: 8000,
		Args: []string{"--verbose"}, Env: map[string]*string{"EPP_ACCOUNT": value(appSecret)}, Networks: []string{"198.51.100.7"}}}
}

// appVhostEnv is an appHost with a created app vhost, started when started is set.
func appVhostEnv(t *testing.T, started bool) *appHost {
	t.Helper()
	h := appEnv(t)
	if v := runJob(t, h.web, "vhost.create", h.admin, appCreateArgs(h.o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v %+v", v, v.Error)
	}
	if started {
		h.open[8000] = appUID
		if v := h.restart(t); v.Status != state.JobSucceeded {
			t.Fatalf("start: %+v %+v", v, v.Error)
		}
	}
	return h
}

func (h *appHost) restart(t *testing.T) agent.JobView {
	t.Helper()
	return runJob(t, h.web, "vhost.app.restart", h.owner, VhostIDArgs{VhostID: "v00001"})
}

func (h *appHost) read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// unitCommands lists what was done to the app's unit and its port's label since mark.
func (h *appHost) unitCommands(mark int) []string {
	var out []string
	for _, c := range h.run.Calls()[mark:] {
		if slices.Contains(c.Argv, appUnit) || c.Argv[0] == semanage && c.Argv[2] != "-l" {
			out = append(out, strings.Join(c.Argv[1:], " "))
		}
	}
	return out
}

func TestAppVhostCreate(t *testing.T) {
	h := appVhostEnv(t, false)
	sv := vhostState(t, h.env)
	if sv.Status != state.VhostActive || sv.App == nil || sv.App.Port != 8000 || sv.App.Started || sv.App.Env["EPP_ACCOUNT"] != appSecret {
		t.Errorf("state = %+v, app %+v", sv, sv.App)
	}
	for _, dir := range []string{"private", "transfer"} {
		if fi, err := os.Stat(filepath.Join(h.root, "srv/www/v00001", dir)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v", dir, fi, err)
		}
	}
	if _, err := os.Stat(filepath.Join(h.root, "srv/www/v00001/public")); !os.IsNotExist(err) {
		t.Errorf("an app got a web root: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(h.root, appEnvRel)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("environment file: %v, %v", fi, err)
	}
	if unit := h.read(t, appUnitRel); strings.Contains(unit, appSecret) || !strings.Contains(unit, "app run -port 8000 -- /srv/www/v00001/private/epp/server --verbose\n") {
		t.Errorf("unit:\n%s", unit)
	}
	if front := frontConfig(t, h.env); !strings.Contains(front, "http://127.0.0.1:8000/") || !strings.Contains(front, "Require ip 198.51.100.7\n") {
		t.Errorf("front:\n%s", front)
	}
	if rules := h.read(t, "etc/paddock/nftables.conf"); !strings.Contains(rules, "tcp dport { 8000 }") {
		t.Errorf("firewall:\n%s", rules)
	}
	if got, want := h.unitCommands(0), []string{"port -a -t paddock_app_port_t -p tcp 8000"}; !slices.Equal(got, want) {
		t.Errorf("commands = %q, want %q: nothing is uploaded yet, so nothing may start", got, want)
	}
}

func TestAppVhostCreateRefusals(t *testing.T) {
	h := appEnv(t)
	wantJobError(t, runJob(t, h.web, "vhost.create", h.owner, appCreateArgs(h.o)), api.CodeForbidden)
	h.open[9000] = 0
	for name, tt := range map[string]struct {
		change func(*VhostCreateArgs)
		code   api.Code
	}{
		"PHP":          {func(a *VhostCreateArgs) { a.PHPVersion = "8.3" }, api.CodeInvalidArgument},
		"database":     {func(a *VhostCreateArgs) { a.Database = "x" }, api.CodeInvalidArgument},
		"redirect":     {func(a *VhostCreateArgs) { a.Redirect = &RedirectArgs{URL: "https://x.example.com/"} }, api.CodeInvalidArgument},
		"program":      {func(a *VhostCreateArgs) { a.App.Program = "../../../bin/sh" }, api.CodeInvalidArgument},
		"system port":  {func(a *VhostCreateArgs) { a.App.Port = 443 }, api.CodeInvalidArgument},
		"port in use":  {func(a *VhostCreateArgs) { a.App.Port = 9000 }, api.CodeConflict},
		"loader":       {func(a *VhostCreateArgs) { a.App.Env = map[string]*string{"LD_PRELOAD": value("x")} }, api.CodeInvalidArgument},
		"empty secret": {func(a *VhostCreateArgs) { a.App.Env = map[string]*string{"A": nil} }, api.CodeInvalidArgument},
		"network":      {func(a *VhostCreateArgs) { a.App.Networks = []string{"everyone"} }, api.CodeInvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			args := appCreateArgs(h.o)
			tt.change(&args)
			wantJobError(t, runJob(t, h.web, "vhost.create", h.admin, args), tt.code)
		})
	}
	if vs, err := h.store.ListVhosts(context.Background(), 0); err != nil || len(vs) != 0 {
		t.Errorf("vhosts = %+v, %v", vs, err)
	}
	if v := runJob(t, h.web, "vhost.create", h.admin, appCreateArgs(h.o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v.Error)
	}
	again := appCreateArgs(h.o)
	again.PrimaryDomain = "other.example.com"
	wantJobError(t, runJob(t, h.web, "vhost.create", h.admin, again), api.CodeConflict)
}

// A create that fails late leaves no user, file, rule or label behind.
func TestAppVhostCreateRollsBack(t *testing.T) {
	h := appEnv(t)
	labeled := false
	h.run.OnFunc(func(argv []string) bool {
		if argv[0] == semanage && argv[2] == "-a" {
			labeled = true
		}
		return labeled && argv[0] == semanage && argv[2] == "-l"
	}).Return(system.Result{Stdout: []byte("paddock_app_port_t             tcp      8000\n")}, nil)
	h.run.On("/usr/sbin/apachectl", "configtest").Fail("bad config")
	wantJobError(t, runJob(t, h.web, "vhost.create", h.admin, appCreateArgs(h.o)), api.CodeApplyFailed)
	for _, rel := range []string{appUnitRel, appEnvRel, "etc/httpd/conf.d/paddock-v00001.conf", "srv/www/v00001"} {
		if _, err := os.Stat(filepath.Join(h.root, rel)); !os.IsNotExist(err) {
			t.Errorf("%s is left behind: %v", rel, err)
		}
	}
	if rules := h.read(t, "etc/paddock/nftables.conf"); strings.Contains(rules, "8000") {
		t.Errorf("the firewall still guards the port:\n%s", rules)
	}
	if got := h.unitCommands(0); !slices.Contains(got, "port -d -p tcp 8000") {
		t.Errorf("commands = %q, want the port's label removed", got)
	}
	if got := h.run.Commands(); !slices.Contains(got, "/usr/sbin/userdel v00001") {
		t.Errorf("the user is left behind: %q", got)
	}
}

func TestAppSecretsStayInTheAgent(t *testing.T) {
	ctx := context.Background()
	h := appVhostEnv(t, false)
	set := VhostAppArgs{VhostID: "v00001", AppArgs: *appCreateArgs(h.o).App}
	if v := runJob(t, h.web, "vhost.app.set", h.admin, set); v.Status != state.JobSucceeded {
		t.Fatalf("set: %+v", v.Error)
	}
	entries, err := h.store.ListAudit(ctx, 0, 0, 100)
	if err != nil || len(entries) == 0 {
		t.Fatalf("audit = %v, %v", entries, err)
	}
	if got := fmt.Sprintf("%+v", entries); strings.Contains(got, appSecret) {
		t.Errorf("the audit log holds the secret: %s", got)
	}
	var got map[string]any
	if err := h.web.Call(ctx, "vhost.get", h.owner, "", VhostIDArgs{VhostID: "v00001"}, &got); err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got); strings.Contains(s, appSecret) || !strings.Contains(s, "EPP_ACCOUNT") {
		t.Errorf("vhost.get = %s", s)
	}
}

func TestAppRestart(t *testing.T) {
	h := appVhostEnv(t, false)
	mark := len(h.run.Calls())
	wantJobError(t, h.restart(t), api.CodeApplyFailed)
	if got, want := h.unitCommands(mark), []string{"enable --now " + appUnit, "disable --now " + appUnit}; !slices.Equal(got, want) {
		t.Errorf("a program that never listens: %q, want %q", got, want)
	}
	if vhostState(t, h.env).App.Started {
		t.Error("a program that never listened counts as started")
	}

	h.open[8000] = 48
	wantJobError(t, h.restart(t), api.CodeConflict)

	h.open[8000] = appUID
	for _, want := range []string{"enable --now " + appUnit, "restart " + appUnit} {
		mark = len(h.run.Calls())
		if v := h.restart(t); v.Status != state.JobSucceeded {
			t.Fatalf("%s: %+v", want, v.Error)
		}
		if got := h.unitCommands(mark); !slices.Equal(got, []string{want}) {
			t.Errorf("commands = %q, want %q", got, want)
		}
		if !vhostState(t, h.env).App.Started {
			t.Error("the start was not recorded")
		}
	}

	// Another user's program on the port is not the app answering.
	h.open[8000] = 48
	wantJobError(t, h.restart(t), api.CodeApplyFailed)

	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: h.o.ID + 1}
	wantJobError(t, runJob(t, h.web, "vhost.app.restart", stranger, VhostIDArgs{VhostID: "v00001"}), api.CodeNotFound)
}

// The check runs as the vhost's user in its sandbox, and its findings reach the owner.
func TestAppRestartNamesWhatIsMissing(t *testing.T) {
	h := appEnv(t)
	h.run = &system.Fake{}
	h.host.Run = h.run
	h.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, "-program") }).Times(1).
		Return(system.Result{Stdout: []byte(`{"missing":["libatomic.so.1 (64-bit)","libfoo.so.2"]}`)}, nil)
	h.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, "-program") }).
		Return(system.Result{Stdout: []byte(`{"problem":"epp/server is not uploaded yet"}`)}, nil)
	if v := runJob(t, h.web, "vhost.create", h.admin, appCreateArgs(h.o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v.Error)
	}
	mark := len(h.run.Calls())
	for _, want := range []string{"libatomic.so.1 (64-bit), libfoo.so.2. On the server, dnf provides '*/libatomic.so.1'", "is not uploaded yet"} {
		v := h.restart(t)
		wantJobError(t, v, api.CodeConflict)
		if v.Error != nil && !strings.Contains(v.Error.Message, want) {
			t.Errorf("error = %q, want %q", v.Error.Message, want)
		}
	}
	if got := h.unitCommands(mark); len(got) != 0 {
		t.Errorf("a program the server cannot run was started: %q", got)
	}
	check := strings.Join(h.run.Calls()[mark].Argv, " ")
	if !strings.Contains(check, "--uid=v00001") || !strings.HasSuffix(check, "-- /usr/bin/paddock app check -dir /srv/www/v00001/private -program epp/server") {
		t.Errorf("check = %q", check)
	}
}

func TestAppSet(t *testing.T) {
	h := appVhostEnv(t, true)
	ctx := context.Background()
	set := VhostAppArgs{VhostID: "v00001", AppArgs: AppArgs{Program: "epp/server2", Port: 8001, Env: map[string]*string{"EPP_ACCOUNT": nil, "MODE": value("live")}}}
	wantCode(t, h.web.Call(ctx, "vhost.app.set", h.owner, "", set, nil), api.CodeForbidden)

	// The new program never listens on 8001, so the old settings come back.
	before := h.read(t, appUnitRel) + h.read(t, appEnvRel) + frontConfig(t, h.env) + h.read(t, "etc/paddock/nftables.conf")
	mark := len(h.run.Calls())
	wantJobError(t, runJob(t, h.web, "vhost.app.set", h.admin, set), api.CodeApplyFailed)
	if after := h.read(t, appUnitRel) + h.read(t, appEnvRel) + frontConfig(t, h.env) + h.read(t, "etc/paddock/nftables.conf"); after != before {
		t.Errorf("files after a failed change:\n%s", after)
	}
	if app := vhostState(t, h.env).App; app.Port != 8000 || app.Program != "epp/server" || app.Env["EPP_ACCOUNT"] != appSecret || !app.Started {
		t.Errorf("state after a failed change = %+v", app)
	}
	restarts := 0
	for _, c := range h.unitCommands(mark) {
		if c == "restart "+appUnit {
			restarts++
		}
	}
	if restarts != 2 {
		t.Errorf("%d restarts, want one with the new settings and one with the old", restarts)
	}

	h.open[8001] = appUID
	if v := runJob(t, h.web, "vhost.app.set", h.admin, set); v.Status != state.JobSucceeded {
		t.Fatalf("set: %+v", v.Error)
	}
	app := vhostState(t, h.env).App
	if app.Port != 8001 || app.Env["EPP_ACCOUNT"] != appSecret || app.Env["MODE"] != "live" || !app.Started || len(app.Networks) != 0 {
		t.Errorf("state = %+v", app)
	}
	if front := frontConfig(t, h.env); !strings.Contains(front, ":8001/") || strings.Contains(front, "Require ip") {
		t.Errorf("front:\n%s", front)
	}

	// Only the access list changes, so the program keeps running.
	set.Networks, mark = []string{"203.0.113.0/24"}, len(h.run.Calls())
	set.Env = map[string]*string{"EPP_ACCOUNT": nil, "MODE": nil}
	if v := runJob(t, h.web, "vhost.app.set", h.admin, set); v.Status != state.JobSucceeded {
		t.Fatalf("set networks: %+v", v.Error)
	}
	if got := h.unitCommands(mark); slices.Contains(got, "restart "+appUnit) {
		t.Errorf("an access list change restarted the program: %q", got)
	}
}

func TestAppSuspendResumeAndDelete(t *testing.T) {
	h := appVhostEnv(t, true)
	id := VhostIDArgs{VhostID: "v00001"}
	mark := len(h.run.Calls())
	if v := runJob(t, h.web, "vhost.suspend", h.admin, id); v.Status != state.JobSucceeded {
		t.Fatalf("suspend: %+v", v.Error)
	}
	if got := h.unitCommands(mark); !slices.Equal(got, []string{"disable --now " + appUnit}) || !strings.Contains(frontConfig(t, h.env), "RedirectMatch 503") {
		t.Errorf("suspend: %q\n%s", got, frontConfig(t, h.env))
	}
	wantJobError(t, h.restart(t), api.CodeConflict)
	mark = len(h.run.Calls())
	if v := runJob(t, h.web, "vhost.resume", h.admin, id); v.Status != state.JobSucceeded {
		t.Fatalf("resume: %+v", v.Error)
	}
	if got := h.unitCommands(mark); !slices.Equal(got, []string{"enable --now " + appUnit}) || !strings.Contains(frontConfig(t, h.env), "ProxyPass ") {
		t.Errorf("resume: %q\n%s", got, frontConfig(t, h.env))
	}

	h.run.On(semanage, "port", "-l").Return(system.Result{Stdout: []byte("http_port_t  tcp  8123\npaddock_app_port_t             tcp      8000\n")}, nil)
	mark = len(h.run.Calls())
	if v := runJob(t, h.web, "vhost.delete", h.owner, VhostDeleteArgs{VhostID: id.VhostID, Confirm: "epp.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v.Error)
	}
	if got, want := h.unitCommands(mark), []string{"disable --now " + appUnit, "port -d -p tcp 8000"}; !slices.Equal(got, want) {
		t.Errorf("delete: %q, want %q", got, want)
	}
	for _, rel := range []string{appUnitRel, appEnvRel, "etc/httpd/conf.d/paddock-v00001.conf", "srv/www/v00001"} {
		if _, err := os.Stat(filepath.Join(h.root, rel)); !os.IsNotExist(err) {
			t.Errorf("%s is left behind: %v", rel, err)
		}
	}
	if rules := h.read(t, "etc/paddock/nftables.conf"); strings.Contains(rules, "8000") {
		t.Errorf("firewall:\n%s", rules)
	}
}

func TestReconcileRepairsAnApp(t *testing.T) {
	h := appVhostEnv(t, true)
	if err := os.WriteFile(filepath.Join(h.root, appUnitRel), []byte("[Service]\nUser=root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := func() string { return h.read(t, appUnitRel) }
	mark := len(h.run.Calls())
	res, err := Reconcile(context.Background(), h.store, h.host)
	if err != nil || len(res.Errors) != 0 {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if !strings.Contains(want(), "User=v00001\n") {
		t.Errorf("unit:\n%s", want())
	}
	if got := h.unitCommands(mark); !slices.Contains(got, "restart "+appUnit) || !slices.Contains(got, "enable --now "+appUnit) {
		t.Errorf("commands = %q", got)
	}
}

// What needs a web root, PHP or a database refuses an app, and what serves visitors takes one.
func TestAppVhostInOtherOperations(t *testing.T) {
	ctx := context.Background()
	h := appVhostEnv(t, false)
	id := "v00001"
	for op, args := range map[string]any{
		"vhost.php.switch":   VhostPHPSwitchArgs{VhostID: id, Version: "8.3"},
		"vhost.redirect.set": VhostRedirectArgs{VhostID: id, RedirectArgs: RedirectArgs{URL: "https://x.example.com/"}},
		"vhost.storage.set":  VhostStorageArgs{VhostID: id, On: false},
	} {
		var job api.JobResult
		if err := h.web.Call(ctx, op, h.owner, "", args, &job); err != nil {
			wantCode(t, err, api.CodeConflict)
			continue
		}
		wantJobError(t, runJob(t, h.web, op, h.owner, args), api.CodeConflict)
	}
	if err := h.web.Call(ctx, "vhost.https_redirect.set", h.owner, "", VhostHTTPSRedirectArgs{VhostID: id}, nil); err != nil {
		t.Errorf("plain HTTP: %v", err)
	}
	if front := frontConfig(t, h.env); strings.Count(front, "Require ip 198.51.100.7") != 2 {
		t.Errorf("the access list does not cover plain HTTP:\n%s", front)
	}
}

func TestAppBackupAndHealth(t *testing.T) {
	ctx := context.Background()
	h := appVhostEnv(t, true)
	h.run.On(systemdRun).Return(system.Result{Stdout: privateStream(t)}, nil)
	mark := len(h.run.Calls())
	if v, err := runBackup(t, h.env); err != nil || v.Files == 0 {
		t.Errorf("backup = %+v, %v", v, err)
	}
	if got := strings.Join(h.run.Commands()[mark:], "\n"); !strings.Contains(got, "-include private\n") && !strings.HasSuffix(got, "-include private") {
		t.Errorf("an app's backup covers more than its private folder:\n%s", got)
	}
	health, err := serverHealth(ctx, h.store, h.host)
	if err != nil || len(health) != 1 || !health[0].App || health[0].Program != UnitActive || health[0].FPM != "" {
		t.Errorf("health = %+v, %v", health, err)
	}
}

func TestAppLog(t *testing.T) {
	ctx := context.Background()
	h := appVhostEnv(t, false)
	h.run.OnCall(func(c system.Call) bool { return c.Argv[0] == journalctl && slices.Contains(c.Argv, "--unit="+appUnit) }).
		Return(system.Result{Stdout: []byte("2027-01-02T10:00:00+0000 host paddock-app-v00001[9]: listening\n-- cursor: s=abc\n")}, nil)
	var log AppLog
	if err := h.web.Call(ctx, "vhost.app.log", h.owner, "", VhostAppLogArgs{VhostID: "v00001"}, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Lines) != 1 || !strings.Contains(log.Lines[0], "listening") || log.Cursor != "s=abc" {
		t.Errorf("log = %+v", log)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: h.o.ID + 1}
	wantCode(t, h.web.Call(ctx, "vhost.app.log", stranger, "", VhostAppLogArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
	wantCode(t, h.web.Call(ctx, "vhost.app.log", h.owner, "", VhostAppLogArgs{VhostID: "v00001", Lines: 5000}, nil), api.CodeInvalidArgument)
	wantCode(t, h.web.Call(ctx, "vhost.app.log", h.owner, "", VhostAppLogArgs{VhostID: "v00001", Cursor: "--root=/x y"}, nil), api.CodeInvalidArgument)
}

func TestAppPortLabelFallsBackToModify(t *testing.T) {
	h := appEnv(t)
	h.run.On(semanage, "port", "-a").Fail("ValueError: Port tcp/8000 already defined")
	if v := runJob(t, h.web, "vhost.create", h.admin, appCreateArgs(h.o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v.Error)
	}
	if got := h.unitCommands(0); !slices.Contains(got, "port -m -t paddock_app_port_t -p tcp 8000") {
		t.Errorf("commands = %q", got)
	}
}

func TestListeners(t *testing.T) {
	h := &Host{Proc: func(name string) ([]byte, error) {
		return []byte(map[string]string{
			"net/tcp": "  sl  local_address ...\n" +
				"   0: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1 1\n" +
				"   1: 0100007F:1F40 0100007F:9000 01 00000000:00000000 00:00000000 00000000  1002        0 1 1\n" +
				"   2: 0F02000A:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 1 1\n",
			"net/tcp6": "  sl  local_address ...\n" +
				"   0: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1004        0 1 1\n",
		}[name]), nil
	}}
	got, err := h.listeners(8000)
	want := []listener{{uid: 1001, loopback: true}, {uid: 1003}, {uid: 1004, loopback: true}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("listeners = %+v, %v, want %+v", got, err, want)
	}
}
