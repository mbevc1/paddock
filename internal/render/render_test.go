package render

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/validate"
)

var update = flag.Bool("update", false, "rewrite golden files")

// reference returns the §7 reference vhost: v00012, owner 3, PHP 8.3, shop.example.com.
func reference(t *testing.T) (Vhost, Limits) {
	t.Helper()
	v, err := NewVhost(12, 3, "8.3", "shop.example.com", []string{"www.shop.example.com"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLimits(3, 2048, 200, 512)
	if err != nil {
		t.Fatal(err)
	}
	return v, l
}

func goldenFiles(t *testing.T) map[string]File {
	t.Helper()
	v, l := reference(t)
	php83, err := NewPHP("8.3")
	if err != nil {
		t.Fatal(err)
	}
	dropIns, err := SandboxDropIns(v)
	if err != nil {
		t.Fatal(err)
	}
	must := func(f File, err error) File {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	files := map[string]File{
		"httpd-unit":      must(BackendUnit()),
		"fpm-unit-83":     must(FPMUnit(php83)),
		"sandbox-httpd":   dropIns[0],
		"sandbox-fpm":     dropIns[1],
		"owner-slice":     must(OwnerSlice(l)),
		"user-slice":      must(UserSliceDropIn(v, l)),
		"backend-httpd":   must(BackendHTTPD(v)),
		"fpm":             must(FPM(v)),
		"front-acme":      must(Front(v, FrontOptions{TLS: TLSACME})),
		"front-upload":    must(Front(v, FrontOptions{TLS: TLSUpload})),
		"front-suspended": must(Front(v, FrontOptions{TLS: TLSACME, Suspended: true})),
		"mount-jail":      must(JailMount(v)),
		"tmpfiles":        must(Tmpfiles(v)),
	}
	job, err := NewCronJob(3, "every 5m", "private/app/artisan", []string{"schedule:run", "--quiet"})
	if err != nil {
		t.Fatal(err)
	}
	cron, err := CronUnits(v, job)
	if err != nil {
		t.Fatal(err)
	}
	files["cron-service"], files["cron-timer"] = cron[0], cron[1]
	site, err := NewPMASite("db.panel.example.com", "panel.example.com", "8.4")
	if err != nil {
		t.Fatal(err)
	}
	pma, err := PMAFiles(site)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"pma-httpd", "pma-fpm", "pma-sandbox-httpd", "pma-sandbox-fpm", "pma-config", "pma-signon", "pma-tmpfiles"} {
		files[name] = pma[i]
	}
	files["pma-front"] = must(PMAFront(site))

	lib, err := v.WithLibrary(true)
	if err != nil {
		t.Fatal(err)
	}
	libDropIns, err := SandboxDropIns(lib)
	if err != nil {
		t.Fatal(err)
	}
	files["library-sandbox-fpm"] = libDropIns[1]
	files["library-fpm"] = must(FPM(lib))
	libCron, err := CronUnits(lib, job)
	if err != nil {
		t.Fatal(err)
	}
	files["library-cron-service"] = libCron[0]

	keep, err := NewRedirectVhost(13, 3, "old.example.com", []string{"www.old.example.com"}, "https://new.example.com/blog/", 301, true)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := NewRedirectVhost(14, 3, "promo.example.com", nil, "https://shop.example.com/sale?src=promo", 302, false)
	if err != nil {
		t.Fatal(err)
	}
	files["front-redirect-keep-path"] = must(Front(keep, FrontOptions{TLS: TLSACME}))
	files["front-redirect-exact"] = must(Front(exact, FrontOptions{TLS: TLSUpload}))
	files["front-redirect-suspended"] = must(Front(keep, FrontOptions{TLS: TLSACME, Suspended: true}))
	plain, err := v.WithAllowHTTP(true)
	if err != nil {
		t.Fatal(err)
	}
	files["front-http-acme"] = must(Front(plain, FrontOptions{TLS: TLSACME}))
	files["front-http-upload"] = must(Front(plain, FrontOptions{TLS: TLSUpload}))
	files["front-http-suspended"] = must(Front(plain, FrontOptions{TLS: TLSACME, Suspended: true}))
	temp, err := plain.WithTempName("k3x9q2m7.staging.example.net")
	if err != nil {
		t.Fatal(err)
	}
	files["front-temp"] = must(Front(temp, FrontOptions{TLS: TLSUpload}))
	files["front-temp-suspended"] = must(Front(temp, FrontOptions{TLS: TLSACME, Suspended: true}))
	app, err := NewAppVhost(15, 3, "epp.example.com", []string{"www.epp.example.com"}, App{Program: "epp/server", Args: []string{"--verbose", "-c=epp/app.yaml"},
		Env: map[string]string{"EPP_USER": "acme", "EPP_PASSWORD": `a "b" \c $d ` + "`e`"}, Port: 8000, Networks: []string{"198.51.100.0/24", "2001:db8::1"}})
	if err != nil {
		t.Fatal(err)
	}
	files["app-unit"], files["app-env"], err = AppFiles(app)
	if err != nil {
		t.Fatal(err)
	}
	files["front-app"] = must(Front(app, FrontOptions{TLS: TLSACME}))
	files["front-app-suspended"] = must(Front(app, FrontOptions{TLS: TLSACME, Suspended: true}))
	appHTTP, err := app.WithAllowHTTP(true)
	if err != nil {
		t.Fatal(err)
	}
	files["front-app-http"] = must(Front(appHTTP, FrontOptions{TLS: TLSUpload}))
	if string(libDropIns[0].Data) != string(dropIns[0].Data) {
		t.Error("the library reached the backend Apache's sandbox")
	}
	return files
}

func TestGolden(t *testing.T) {
	for name, f := range goldenFiles(t) {
		t.Run(name, func(t *testing.T) {
			golden := filepath.Join("testdata", "golden", name)
			content := "# path: " + f.Path + "\n" + string(f.Data)
			if *update {
				if err := os.WriteFile(golden, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run go test -update to create it)", err)
			}
			if content != string(want) {
				t.Errorf("rendered %s differs from %s:\n%s", name, golden, content)
			}
			mode := fileMode
			if name == "app-env" {
				mode = 0o600
			}
			if f.Mode != mode {
				t.Errorf("mode = %v, want %v", f.Mode, mode)
			}
		})
	}
}

var fence = regexp.MustCompile("(?s)```[a-z]*\n(.*?)```")

// TestMatchesSpecification compares the reference renders and the host configs in deploy/ with
// the code blocks in docs/plan.md §7, so the specification and the files cannot drift apart.
func TestMatchesSpecification(t *testing.T) {
	plan, err := os.ReadFile(filepath.Join("..", "..", "docs", "plan.md"))
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(plan), "## 7. Rendered files")
	end := strings.Index(string(plan), "### 7.7")
	if start < 0 || end < start {
		t.Fatal("section 7 not found in docs/plan.md")
	}
	var blocks []string
	for _, m := range fence.FindAllStringSubmatch(string(plan)[start:end], -1) {
		blocks = append(blocks, m[1])
	}

	files := goldenFiles(t)
	backend := string(files["backend-httpd"].Data)
	// §7.2 lists the modules in prose instead of LoadModule lines.
	backend = regexp.MustCompile(`(?m)^LoadModule .*\n`).ReplaceAllString(backend, "")
	backend = strings.TrimPrefix(backend, "\n")

	specs := map[string]string{
		"httpd-unit":    string(files["httpd-unit"].Data),
		"fpm-unit-83":   string(files["fpm-unit-83"].Data),
		"sandbox":       string(files["sandbox-fpm"].Data),
		"owner-slice":   string(files["owner-slice"].Data),
		"backend-httpd": backend,
		"fpm":           string(files["fpm"].Data),
		"front-acme":    string(files["front-acme"].Data),
		"mount-jail":    string(files["mount-jail"].Data),
		"nftables":      string(NFTables([]int{6, 22}, nil).Data),
	}
	for name, path := range map[string]string{
		"panel-http": "etc/httpd/conf.d/paddock-01-panel.conf",
		"sshd":       "etc/ssh/sshd_config.d/50-paddock.conf",
		"sysctl":     "etc/sysctl.d/90-paddock.conf",
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", path))
		if err != nil {
			t.Fatal(err)
		}
		specs[name] = strings.ReplaceAll(string(b), "@HOSTNAME@", "panel.example.com")
	}
	for name, got := range specs {
		found := false
		for _, b := range blocks {
			if b == got {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s matches no code block in docs/plan.md section 7:\n%s", name, got)
		}
	}
}

func TestRedirectVhost(t *testing.T) {
	r, err := NewRedirectVhost(13, 3, "old.example.com", nil, "https://new.example.com/", 301, true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsRedirect() {
		t.Error("IsRedirect = false")
	}
	if _, err := r.WithAllowHTTP(true); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("WithAllowHTTP(true) on a redirect vhost = %v; want ErrInvalid", err)
	}
	site := map[string]func() error{
		"BackendHTTPD":      func() error { _, err := BackendHTTPD(r); return err },
		"FPM":               func() error { _, err := FPM(r); return err },
		"SandboxDropIns":    func() error { _, err := SandboxDropIns(r); return err },
		"Tmpfiles":          func() error { _, err := Tmpfiles(r); return err },
		"JailMount":         func() error { _, err := JailMount(r); return err },
		"AuthorizedKeys":    func() error { _, err := AuthorizedKeys(r, nil); return err },
		"SandboxProperties": func() error { _, err := SandboxProperties(r); return err },
	}
	for name, f := range site {
		if err := f(); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("%s(redirect) = %v; want ErrInvalid", name, err)
		}
	}

	// With its private file space a redirect gets the jail, login slice and keys, and still
	// nothing that serves or runs code.
	stored, err := r.WithStorage(true)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := NewLimits(3, 512, 100, 64)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := JailMount(stored); err != nil || f.Path != "/etc/systemd/system/srv-jail-v00013-old.example.com.mount" {
		t.Errorf("JailMount(redirect with storage) = %s, %v", f.Path, err)
	}
	if _, err := UserSliceDropIn(stored, limits); err != nil {
		t.Errorf("UserSliceDropIn(redirect with storage) = %v", err)
	}
	if _, err := AuthorizedKeys(stored, nil); err != nil {
		t.Errorf("AuthorizedKeys(redirect with storage) = %v", err)
	}
	if props, err := SandboxProperties(stored); err != nil || !slices.Contains(props, "BindPaths=/srv/www/v00013") ||
		!slices.Contains(props, "ReadWritePaths=/srv/www/v00013") {
		t.Errorf("SandboxProperties(redirect with storage) = %q, %v", props, err)
	}
	for name, f := range map[string]func() error{
		"BackendHTTPD":   func() error { _, err := BackendHTTPD(stored); return err },
		"FPM":            func() error { _, err := FPM(stored); return err },
		"SandboxDropIns": func() error { _, err := SandboxDropIns(stored); return err },
		"Tmpfiles":       func() error { _, err := Tmpfiles(stored); return err },
	} {
		if err := f(); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("%s(redirect with storage) = %v; want ErrInvalid", name, err)
		}
	}
	if _, err := UserSliceDropIn(r, limits); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("UserSliceDropIn(redirect) = %v; want ErrInvalid", err)
	}
	for _, tc := range []struct {
		target   string
		code     int
		keepPath bool
	}{
		{"https://new.example.com", 301, true},
		{"https://new.example.com/blog", 301, true},
		{"https://new.example.com/?q=1", 301, true},
		{"https://new.example.com/$1", 301, false},
		{"https://new.example.com/", 307, false},
		{"", 301, false},
	} {
		if _, err := NewRedirectVhost(13, 3, "old.example.com", nil, tc.target, tc.code, tc.keepPath); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("NewRedirectVhost(%q, %d, %v) = %v; want ErrInvalid", tc.target, tc.code, tc.keepPath, err)
		}
	}
	if _, err := NewRedirectVhost(13, 3, "old.example.com", []string{"old.example.com"}, "https://new.example.com/", 301, true); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("repeated domain = %v", err)
	}
}

func TestRejectsUnvalidatedInput(t *testing.T) {
	var zero Vhost
	if _, err := BackendHTTPD(zero); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("BackendHTTPD(zero) = %v", err)
	}
	if _, err := FPM(zero); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("FPM(zero) = %v", err)
	}
	if _, err := Front(zero, FrontOptions{TLS: TLSACME}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("Front(zero) = %v", err)
	}
	if _, err := SandboxDropIns(zero); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("SandboxDropIns(zero) = %v", err)
	}
	if _, err := Tmpfiles(zero); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("Tmpfiles(zero) = %v", err)
	}
	if _, err := JailMount(zero); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("JailMount(zero) = %v", err)
	}
	if _, err := OwnerSlice(Limits{}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("OwnerSlice(zero) = %v", err)
	}
	if _, err := FPMUnit(PHP{}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("FPMUnit(zero) = %v", err)
	}
	v, _ := reference(t)
	if _, err := Front(v, FrontOptions{TLS: "self"}); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("Front with unknown TLS = %v", err)
	}

	for _, tc := range []struct {
		name    string
		n       int
		owner   int64
		php     string
		primary string
		aliases []string
		max     int
	}{
		{"vhost number 0", 0, 3, "8.3", "a.example.com", nil, 10},
		{"owner 0", 1, 0, "8.3", "a.example.com", nil, 10},
		{"PHP 7.4", 1, 3, "7.4", "a.example.com", nil, 10},
		{"newline in domain", 1, 3, "8.3", "a.example.com\nInclude /etc/shadow", nil, 10},
		{"directive in alias", 1, 3, "8.3", "a.example.com", []string{"b.example.com ProxyPass"}, 10},
		{"duplicate alias", 1, 3, "8.3", "a.example.com", []string{"A.example.com"}, 10},
		{"wildcard", 1, 3, "8.3", "*.example.com", nil, 10},
		{"zero children", 1, 3, "8.3", "a.example.com", nil, 0},
	} {
		if _, err := NewVhost(tc.n, tc.owner, tc.php, tc.primary, tc.aliases, tc.max); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", tc.name, err)
		}
	}
	if _, err := NewLimits(3, 0, 200, 512); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("NewLimits(0 MB) = %v", err)
	}
}

func TestJailMountUnitFitsSystemd(t *testing.T) {
	v, err := NewVhost(12, 3, "8.3", "müller-söhne.de", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := v.JailMountUnit(), `srv-jail-v00012-xn\x2d\x2dmller\x2dshne\x2dkcb9d.de.mount`; got != want {
		t.Errorf("IDN jail unit = %q, want %q", got, want)
	}

	label := strings.Repeat("a-", 31) + "a"
	long := strings.Join([]string{label, label, label}, ".") + ".com"
	if _, err := NewVhost(12, 3, "8.3", long, nil, 10); !errors.Is(err, validate.ErrInvalid) || !strings.Contains(err.Error(), "too long for its SFTP folder") {
		t.Errorf("a domain whose jail unit name is too long: %v", err)
	}
	if _, err := NewVhost(12, 3, "8.3", "shop.example.com", []string{long}, 10); err != nil {
		t.Errorf("a long alias, which needs no jail unit: %v", err)
	}
}

func TestMountUnitName(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/jail/v00012/shop.example.com": "srv-jail-v00012-shop.example.com.mount",
		"/srv/jail/v00012/my-site.org":      `srv-jail-v00012-my\x2dsite.org.mount`,
		"/srv/jail/v00012/opt/remi":         "srv-jail-v00012-opt-remi.mount",
		"/srv/a-b":                          `srv-a\x2db.mount`,
		"/":                                 "-.mount",
	} {
		if got := MountUnitName(in); got != want {
			t.Errorf("MountUnitName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSliceMemoryUnits(t *testing.T) {
	l, err := NewLimits(3, 1536, 100, 64)
	if err != nil {
		t.Fatal(err)
	}
	f, err := OwnerSlice(l)
	if err != nil || !strings.Contains(string(f.Data), "MemoryMax=1536M\n") {
		t.Errorf("OwnerSlice = %q, %v", f.Data, err)
	}
}

// TestDeployedBackendUnitMatches keeps the unit the RPM ships in step with the renderer.
func TestDeployedBackendUnitMatches(t *testing.T) {
	want, err := BackendUnit()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "paddock-httpd@.service"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want.Data) {
		t.Errorf("deploy/systemd/paddock-httpd@.service differs from render.BackendUnit:\n%s", got)
	}
}

// TestTimeoutsNest keeps each layer waiting longer than the one inside it, so PHP-FPM ends a
// slow request before either proxy gives up on it.
func TestTimeoutsNest(t *testing.T) {
	files := goldenFiles(t)
	seconds := func(name, pattern string) int {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(string(files[name].Data))
		if m == nil {
			t.Fatalf("%s has no %s", name, pattern)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	fpm := seconds("fpm", `(?m)^request_terminate_timeout = (\d+)s$`)
	backend := seconds("backend-httpd", `(?m)^ProxyTimeout (\d+)$`)
	front := seconds("front-acme", `ProxyPass +/ \S+ timeout=(\d+)\n`)
	if fpm >= backend || backend >= front {
		t.Errorf("timeouts FPM %ds, backend %ds, front %ds must increase outwards", fpm, backend, front)
	}
}

// The backend loads no httpd.conf, and Apache writes an undefined log nickname literally on
// every line, so each nickname the backend logs with must be defined in its own config.
func TestBackendLogFormatsAreDefined(t *testing.T) {
	backend := string(goldenFiles(t)["backend-httpd"].Data)
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^LogFormat ".*" (\w+)$`).FindAllStringSubmatch(backend, -1) {
		defined[m[1]] = true
	}
	used := regexp.MustCompile(`(?m)^CustomLog \S+ (\S+)$`).FindAllStringSubmatch(backend, -1)
	if len(used) == 0 {
		t.Fatal("the backend has no CustomLog")
	}
	for _, m := range used {
		if !defined[m[1]] {
			t.Errorf("CustomLog uses %q, which the backend config does not define", m[1])
		}
	}
}

// Each PHP version listens on its own socket, so a switch can start the new FPM master while
// the old one still serves.
func TestFPMSocketIsPerVersion(t *testing.T) {
	for _, tc := range []struct{ php, socket string }{
		{"8.2", "/run/paddock/fpm/v00012/php82.sock"},
		{"8.4", "/run/paddock/fpm/v00012/php84.sock"},
	} {
		v, err := NewVhost(12, 3, tc.php, "shop.example.com", nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		if v.FPMSocket() != tc.socket {
			t.Errorf("FPMSocket() for %s = %q, want %q", tc.php, v.FPMSocket(), tc.socket)
		}
		fpm, err := FPM(v)
		if err != nil {
			t.Fatal(err)
		}
		backend, err := BackendHTTPD(v)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(fpm.Data), "listen = "+tc.socket+"\n") {
			t.Errorf("FPM config for %s does not listen on %s", tc.php, tc.socket)
		}
		if !strings.Contains(string(backend.Data), `"proxy:unix:`+tc.socket+`|fcgi://localhost"`) {
			t.Errorf("backend config for %s does not proxy to %s", tc.php, tc.socket)
		}
	}
}

func TestFPMPHPSettings(t *testing.T) {
	v, _ := reference(t)
	f, err := FPM(v)
	if err != nil {
		t.Fatal(err)
	}
	defaults := string(f.Data)
	for _, want := range []string{
		"php_admin_value[memory_limit] = 128M\n", "php_admin_value[upload_max_filesize] = 2M\n",
		"php_admin_value[post_max_size] = 8M\n", "php_admin_value[max_execution_time] = 30\n",
	} {
		if !strings.Contains(defaults, want) {
			t.Errorf("default FPM config lacks %q", want)
		}
	}

	raised, err := v.WithPHP(PHPSettings{MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120}, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if f, err = FPM(raised); err != nil {
		t.Fatal(err)
	}
	got := string(f.Data)
	for _, want := range []string{
		"php_admin_value[memory_limit] = 512M\n", "php_admin_value[upload_max_filesize] = 64M\n",
		"php_admin_value[post_max_size] = 64M\n", "php_admin_value[max_execution_time] = 120\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("raised FPM config lacks %q", want)
		}
	}

	if _, err := v.WithPHP(PHPSettings{MemoryLimitMB: 4096, UploadMaxMB: 2, MaxExecutionS: 30}, 2048); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("memory above the owner's limit: %v", err)
	}
}

func TestOwnerAccountFiles(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop"
	f, err := OwnerAuthorizedKeys(3, []string{key})
	if err != nil || f.Path != "/etc/ssh/authorized_keys/o00003" || !strings.HasPrefix(string(f.Data), "ssh-ed25519 AAAAC3") {
		t.Errorf("OwnerAuthorizedKeys = %+v, %v", f, err)
	}
	if _, err := OwnerAuthorizedKeys(100000, nil); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("owner beyond the account range: %v", err)
	}
	if _, err := OwnerAuthorizedKeys(3, []string{"ssh-rsa AAAA"}); err == nil {
		t.Error("accepted a malformed key")
	}
	l, err := NewLimits(3, 2048, 200, 512)
	if err != nil {
		t.Fatal(err)
	}
	f, err = OwnerUserSliceDropIn(l)
	if err != nil || f.Path != "/etc/systemd/system/user-1000100003.slice.d/limits.conf" || !strings.Contains(string(f.Data), "MemoryMax=2G") {
		t.Errorf("OwnerUserSliceDropIn = %s %q, %v", f.Path, f.Data, err)
	}
	if _, err := OwnerUserSliceDropIn(Limits{}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("unvalidated limits: %v", err)
	}
}

func TestTempName(t *testing.T) {
	v, _ := reference(t)
	temp, err := v.WithTempName("K3X9Q2M7.staging.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if got := temp.ServedNames(); !slices.Equal(got, []string{"k3x9q2m7.staging.example.net"}) {
		t.Errorf("ServedNames = %q", got)
	}
	if temp.Primary() != v.Primary() || temp.JailDir() != v.JailDir() {
		t.Errorf("the temporary name moved the primary domain or the jail: %s, %s", temp.Primary(), temp.JailDir())
	}
	back, err := temp.WithTempName("")
	if err != nil || !slices.Equal(back.ServedNames(), append([]string{v.Primary()}, v.Aliases()...)) {
		t.Errorf("cleared ServedNames = %q, %v", back.ServedNames(), err)
	}
	if _, err := v.WithTempName("not a domain"); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("an invalid name = %v", err)
	}
	r, err := NewRedirectVhost(13, 3, "old.example.com", nil, "https://new.example.com/", 301, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.WithTempName("r1.staging.example.net"); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("a redirect took a temporary name: %v", err)
	}
}
