package ops

import (
	archivetar "archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// pmaServer publishes a release index and release archives the test can change.
type pmaServer struct {
	mu       sync.Mutex
	index    string
	archives map[string][]byte
}

func (s *pmaServer) setIndex(releases ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.index = `{"releases": [` + strings.Join(releases, ",") + `]}`
}

func release(version, php string) string {
	return fmt.Sprintf(`{"version": %q, "date": "2026-11-01", "php_versions": %q}`, version, php)
}

func (s *pmaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == "/version.json" {
		_, _ = w.Write([]byte(s.index))
		return
	}
	name, sig := strings.CutSuffix(r.URL.Path, ".asc")
	b, ok := s.archives[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if sig {
		b = []byte("signature")
	}
	_, _ = w.Write(b)
}

func pmaArchive(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := archivetar.NewWriter(gz)
	top := "phpMyAdmin-" + version + "-all-languages/"
	for name, body := range map[string]string{
		"index.php": "<?php // " + version, "setup/index.php": "<?php", "libraries/classes.php": "<?php",
	} {
		if err := tw.WriteHeader(&archivetar.Header{Name: top + name, Mode: 0o644, Size: int64(len(body)), Typeflag: archivetar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pmaEnv is an agent with PHP 8.3 and 8.4 installed and a release server offering 5.2.3.
func pmaEnv(t *testing.T) (*env, *agent.Client, *api.Actor, *pmaServer) {
	t.Helper()
	e := newEnv(t)
	for _, v := range []string{"8.3", "8.4"} {
		if err := e.store.AddPHPVersion(context.Background(), v); err != nil {
			t.Fatal(err)
		}
	}
	srv := &pmaServer{archives: map[string][]byte{}}
	for _, v := range []string{"5.2.3", "5.2.4"} {
		srv.archives["/"+v+"/phpMyAdmin-"+v+"-all-languages.tar.gz"] = pmaArchive(t, v)
	}
	srv.setIndex(release("5.2.3", ">=7.2,<8.5"))
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	e.host.HTTP = ts.Client()
	e.host.PMAIndexURL, e.host.PMAFilesURL = ts.URL+"/version.json", ts.URL
	e.host.LookupUser = func(string) (int, int, error) { return 990, 991, nil }
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "db.panel.example.com", State: "pending"}}, nil
	}
	web := e.client(webUID)
	return e, web, adminSession(t, e, web), srv
}

var enableArgs = PMAEnableArgs{Hostname: "db.panel.example.com", PanelHost: "panel.example.com"}

func (e *env) pmaPath(rel string) string { return filepath.Join(e.root, BasePMA, rel) }

func pmaState(t *testing.T, e *env) state.PMA {
	t.Helper()
	p, err := e.store.GetPMA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPMAEnable(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	p := pmaState(t, e)
	if !p.Enabled || p.Hostname != "db.panel.example.com" || p.PanelHost != "panel.example.com" || p.PHPVersion != "8.4" ||
		p.Current != "5.2.3" || p.CurrentPHP != ">=7.2,<8.5" {
		t.Fatalf("site = %+v", p)
	}
	if b, err := os.ReadFile(e.pmaPath("current/index.php")); err != nil || string(b) != "<?php // 5.2.3" {
		t.Errorf("current/index.php = %q, %v", b, err)
	}
	if b, _ := os.ReadFile(e.pmaPath("releases/5.2.3/config.inc.php")); !strings.Contains(string(b), "require '/etc/paddock/phpmyadmin/config.inc.php'") {
		t.Errorf("release config = %q", b)
	}
	if _, err := os.Stat(e.pmaPath("releases/5.2.3/setup")); !os.IsNotExist(err) {
		t.Errorf("setup folder kept: %v", err)
	}
	if target, _ := os.Readlink(e.pmaPath("current")); target != "releases/5.2.3" {
		t.Errorf("current -> %q", target)
	}
	if fi, err := os.Stat(e.pmaPath("secret")); err != nil || fi.Mode().Perm() != 0o640 || fi.Size() != 65 {
		t.Errorf("secret: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(e.pmaPath("downloads")); len(entries) != 0 {
		t.Errorf("downloads left behind: %v", entries)
	}
	for _, f := range []string{"etc/paddock/httpd/paddock-pma.conf", "etc/paddock/fpm/paddock-pma.conf",
		"etc/paddock/phpmyadmin/config.inc.php", "etc/httpd/conf.d/paddock-phpmyadmin.conf",
		"etc/systemd/system/paddock-php84-fpm@paddock-pma.service.d/10-sandbox.conf"} {
		if _, err := os.Stat(filepath.Join(e.root, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	cmds := e.run.Commands()
	for _, want := range []string{
		"/usr/bin/gpgv --keyring /usr/share/paddock/phpmyadmin.keyring /var/lib/paddock/phpmyadmin/downloads/phpMyAdmin-5.2.3-all-languages.tar.gz.asc /var/lib/paddock/phpmyadmin/downloads/phpMyAdmin-5.2.3-all-languages.tar.gz",
		"/usr/sbin/restorecon -RF /var/lib/paddock/phpmyadmin/releases/5.2.3",
		"/usr/bin/setpriv --reuid=paddock-pma --regid=paddock-pma --clear-groups -- /opt/remi/php84/root/usr/sbin/php-fpm -t --fpm-config /etc/paddock/fpm/paddock-pma.conf",
		"/usr/bin/systemctl restart paddock-php84-fpm@paddock-pma.service",
		"/usr/bin/systemctl restart paddock-httpd@paddock-pma.service",
		"/usr/bin/systemctl reload httpd.service",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(cmds, "\n"))
		}
	}

	var view PMAView
	if err := web.Call(context.Background(), "pma.status", admin, "", struct{}{}, &view); err != nil {
		t.Fatal(err)
	}
	if !view.Enabled || view.Current != "5.2.3" || view.UpdateAvailable || view.Cert == nil || view.Cert.State != "pending" {
		t.Errorf("status = %+v", view)
	}
}

func TestPMAEnableRefusals(t *testing.T) {
	e, web, admin, srv := pmaEnv(t)
	wantJobError(t, runJob(t, web, "pma.enable", admin, PMAEnableArgs{Hostname: "panel.example.com", PanelHost: "panel.example.com"}), api.CodeInvalidArgument)
	wantJobError(t, runJob(t, web, "pma.enable", admin, PMAEnableArgs{Hostname: "db..example", PanelHost: "panel.example.com"}), api.CodeInvalidArgument)

	srv.setIndex(release("5.2.3", ">=8.5"))
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeConflict)
	if p := pmaState(t, e); p.Enabled || p.PHPVersion != "" {
		t.Errorf("site after refusal = %+v", p)
	}
}

func TestPMAEnableBadSignature(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	e.run.On(gpgv).Fail("gpgv: BAD signature")
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeApplyFailed)
	if _, err := os.Lstat(e.pmaPath("releases/5.2.3")); !os.IsNotExist(err) {
		t.Errorf("unverified release unpacked: %v", err)
	}
	if _, err := os.Lstat(e.pmaPath("current")); !os.IsNotExist(err) {
		t.Errorf("current linked: %v", err)
	}
	if p := pmaState(t, e); p.Enabled || p.Current != "" {
		t.Errorf("site = %+v", p)
	}
}

func TestPMAHostnameOfVhostRefused(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	o, err := e.store.CreateOwner(context.Background(), "acme", state.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateVhost(context.Background(), o.ID, "8.3", "db.panel.example.com", nil); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeConflict)
}

func TestPMAUpdateAndRollback(t *testing.T) {
	ctx := context.Background()
	e, web, admin, srv := pmaEnv(t)
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	wantJobError(t, runJob(t, web, "pma.update", admin, struct{}{}), api.CodeConflict)

	srv.setIndex(release("5.2.3", ">=7.2,<8.5"), release("5.2.4", ">=8.2,<8.4"), release("6.0.0", ">=8.2"))
	var view PMAView
	for range 2 {
		if err := web.Call(ctx, "pma.check", admin, "", struct{}{}, &view); err != nil {
			t.Fatal(err)
		}
	}
	if !view.UpdateAvailable || view.Latest != "5.2.4" || view.NewerMajor != "6.0.0" || view.CheckedAt == nil {
		t.Fatalf("status = %+v", view)
	}
	events, err := e.store.ListEvents(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != state.EventPMARelease || events[0].OwnerID != 0 ||
		!strings.Contains(events[0].Message, "5.2.4 is available; 5.2.3 is installed") {
		t.Errorf("events = %+v", events)
	}

	mark := len(e.run.Calls())
	if v := runJob(t, web, "pma.update", admin, struct{}{}); v.Status != state.JobSucceeded {
		t.Fatalf("update: %+v", v)
	}
	p := pmaState(t, e)
	if p.Current != "5.2.4" || p.Previous != "5.2.3" || p.PHPVersion != "8.3" {
		t.Fatalf("after update = %+v", p)
	}
	if b, _ := os.ReadFile(e.pmaPath("current/index.php")); string(b) != "<?php // 5.2.4" {
		t.Errorf("current/index.php = %q", b)
	}
	cmds := e.run.Commands()[mark:]
	for _, want := range []string{
		"/usr/bin/systemctl disable --now paddock-php84-fpm@paddock-pma.service",
		"/usr/bin/systemctl restart paddock-php83-fpm@paddock-pma.service",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(cmds, "\n"))
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/systemd/system/paddock-php84-fpm@paddock-pma.service.d/10-sandbox.conf")); !os.IsNotExist(err) {
		t.Errorf("old FPM drop-in kept: %v", err)
	}

	if v := runJob(t, web, "pma.rollback", admin, struct{}{}); v.Status != state.JobSucceeded {
		t.Fatalf("rollback: %+v", v)
	}
	p = pmaState(t, e)
	if p.Current != "5.2.3" || p.Previous != "" || p.PHPVersion != "8.4" {
		t.Fatalf("after rollback = %+v", p)
	}
	if b, _ := os.ReadFile(e.pmaPath("current/index.php")); string(b) != "<?php // 5.2.3" {
		t.Errorf("current/index.php = %q", b)
	}
	wantJobError(t, runJob(t, web, "pma.rollback", admin, struct{}{}), api.CodeConflict)
}

func TestPMAUpdatePrunesOldReleases(t *testing.T) {
	e, web, admin, srv := pmaEnv(t)
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	if err := os.MkdirAll(e.pmaPath("releases/5.2.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv.setIndex(release("5.2.4", ">=8.2,<8.5"))
	if err := web.Call(context.Background(), "pma.check", admin, "", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "pma.update", admin, struct{}{}); v.Status != state.JobSucceeded {
		t.Fatalf("update: %+v", v)
	}
	entries, err := os.ReadDir(e.pmaPath("releases"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range entries {
		names = append(names, d.Name())
	}
	if !slices.Equal(names, []string{"5.2.3", "5.2.4"}) {
		t.Errorf("releases = %v", names)
	}
}

func TestPMADisable(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	mark := len(e.run.Calls())
	if v := runJob(t, web, "pma.disable", admin, struct{}{}); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/httpd/conf.d/paddock-phpmyadmin.conf")); !os.IsNotExist(err) {
		t.Errorf("front config kept: %v", err)
	}
	cmds := e.run.Commands()[mark:]
	for _, want := range []string{
		"/usr/sbin/apachectl configtest",
		"/usr/bin/systemctl disable --now paddock-httpd@paddock-pma.service",
		"/usr/bin/systemctl disable --now paddock-php84-fpm@paddock-pma.service",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(cmds, "\n"))
		}
	}
	p := pmaState(t, e)
	if p.Enabled || p.Hostname != "db.panel.example.com" || p.Current != "5.2.3" {
		t.Errorf("site = %+v", p)
	}
	if _, err := os.Stat(e.pmaPath("releases/5.2.3/index.php")); err != nil {
		t.Errorf("release removed: %v", err)
	}

	mark = len(e.run.Calls())
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable again: %+v", v)
	}
	for _, c := range e.run.Commands()[mark:] {
		if strings.HasPrefix(c, gpgv) {
			t.Errorf("enabling again downloaded the release: %s", c)
		}
	}
}

func TestPMAFailedStartRestoresFiles(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	e.run.On("/usr/sbin/httpd", "-t").Fail("Syntax error")
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeApplyFailed)
	for _, f := range []string{"etc/paddock/httpd/paddock-pma.conf", "etc/httpd/conf.d/paddock-phpmyadmin.conf"} {
		if _, err := os.Stat(filepath.Join(e.root, f)); !os.IsNotExist(err) {
			t.Errorf("%s kept: %v", f, err)
		}
	}
	if pmaState(t, e).Enabled {
		t.Error("site recorded as enabled")
	}
}

func TestPMANeedsAdmin(t *testing.T) {
	_, web, _, _ := pmaEnv(t)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: 1}
	if err := web.Call(context.Background(), "pma.status", owner, "", struct{}{}, nil); err == nil {
		t.Fatal("an owner read the phpMyAdmin status")
	}
}

func TestPMACheckWithoutReleaseIsQuiet(t *testing.T) {
	e, web, admin, _ := pmaEnv(t)
	if err := web.Call(context.Background(), "pma.check", admin, "", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	if events, _ := e.store.ListEvents(context.Background(), 0, 10); len(events) != 0 {
		t.Errorf("events = %+v", events)
	}
	if p := pmaState(t, e); p.Latest != "5.2.3" || p.CheckedAt.IsZero() {
		t.Errorf("site = %+v", p)
	}
}

func TestPMAPackaging(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct{ file, want string }{
		{"deploy/sysusers.d/paddock.conf", "u paddock-pma - "},
		{"packaging/paddock.spec", "Requires:       gnupg2\n"},
		{"packaging/paddock.spec", "install -D -m 0644 deploy/phpmyadmin.keyring %{buildroot}%{_datadir}/paddock/phpmyadmin.keyring\n"},
		{"deploy/selinux/paddock.cil", `(filecon "` + BasePMA + `(/.*)?" any (system_u object_r httpd_sys_content_t `},
		{"deploy/selinux/paddock.cil", `(filecon "` + BasePMA + `/(tmp|sessions|logs)(/.*)?" any (system_u object_r httpd_sys_rw_content_t `},
	} {
		if !strings.Contains(read(c.file), c.want) {
			t.Errorf("%s lacks %q", c.file, c.want)
		}
	}
	if PMAKeyring != "/usr/share/paddock/phpmyadmin.keyring" {
		t.Errorf("the RPM installs the keyring at /usr/share/paddock, not %s", PMAKeyring)
	}
	// gpgv reads only binary keyrings; an OpenPGP public key packet starts 0x99 or 0xc6.
	if b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "phpmyadmin.keyring")); err != nil || len(b) == 0 || (b[0] != 0x99 && b[0] != 0xc6) {
		t.Errorf("deploy/phpmyadmin.keyring is missing or not a binary keyring: %v", err)
	}
	if !slices.Equal(pmaWritable, []string{"tmp", "sessions", "logs"}) {
		t.Errorf("writable folders %v differ from the SELinux labels", pmaWritable)
	}
}

func TestPMAStatusReportsPHPRange(t *testing.T) {
	ctx := context.Background()
	_, web, admin, srv := pmaEnv(t)
	status := func() PMAView {
		t.Helper()
		var v PMAView
		if err := web.Call(ctx, "pma.check", admin, "", struct{}{}, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := status(); v.NeedsPHP != ">=7.2,<8.5" || v.PHPMissing {
		t.Errorf("before enabling = %+v", v)
	}
	srv.setIndex(release("5.2.3", ">=8.5"))
	if v := status(); v.NeedsPHP != ">=8.5" || !v.PHPMissing {
		t.Errorf("with no matching PHP = %+v", v)
	}

	srv.setIndex(release("5.2.3", ">=7.2,<8.5"))
	status()
	if v := runJob(t, web, "pma.enable", admin, enableArgs); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	srv.setIndex(release("5.2.3", ">=7.2,<8.5"), release("5.2.4", ">=8.5"))
	if v := status(); v.NeedsPHP != ">=7.2,<8.5" || v.PHPMissing || !v.UpdateAvailable || !v.UpdatePHPMissing {
		t.Errorf("update needing PHP 8.5 = %+v", v)
	}
}
