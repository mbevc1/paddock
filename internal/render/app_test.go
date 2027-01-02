package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/validate"
)

func appVhost(t *testing.T) Vhost {
	t.Helper()
	v, err := NewAppVhost(15, 3, "epp.example.com", nil, App{Program: "server", Port: 8000})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNewAppVhostRefusesBadInput(t *testing.T) {
	for name, a := range map[string]App{
		"no program":  {Port: 8000},
		"program":     {Program: "../../bin/sh", Port: 8000},
		"argument":    {Program: "server", Port: 8000, Args: []string{"a\nExecStartPre=/bin/sh"}},
		"environment": {Program: "server", Port: 8000, Env: map[string]string{"A": "b\nLD_PRELOAD=x"}},
		"port":        {Program: "server", Port: 443},
		"network":     {Program: "server", Port: 8000, Networks: []string{"all"}},
	} {
		if _, err := NewAppVhost(15, 3, "epp.example.com", nil, a); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewAppVhost(15, 3, strings.Repeat("a-", 30)+"a."+strings.Repeat("b-", 30)+"b.com", nil, App{Program: "server", Port: 8000}); err == nil {
		t.Error("a domain too long for its jail mount was accepted")
	}
}

// An app vhost has no PHP, backend Apache or cron, and nothing but an app has an app unit.
func TestAppVhostHasNoSiteFiles(t *testing.T) {
	v := appVhost(t)
	job, err := NewCronJob(1, "every 5m", "x.php", nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, render := range map[string]func() error{
		"backend":  func() error { _, err := BackendHTTPD(v); return err },
		"FPM":      func() error { _, err := FPM(v); return err },
		"sandbox":  func() error { _, err := SandboxDropIns(v); return err },
		"tmpfiles": func() error { _, err := Tmpfiles(v); return err },
		"cron":     func() error { _, err := CronUnits(v, job); return err },
	} {
		if err := render(); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("%s of an app: %v", name, err)
		}
	}
	site, _ := reference(t)
	if _, _, err := AppFiles(site); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("app unit of a site: %v", err)
	}
	if _, _, err := AppFiles(Vhost{}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("app unit of a zero vhost: %v", err)
	}
	props, err := SandboxProperties(v)
	if err != nil || strings.Contains(strings.Join(props, "\n"), "fpm") {
		t.Errorf("one-off commands of an app see FPM sockets: %q, %v", props, err)
	}
}

func TestFrontWithoutNetworksLetsEveryoneIn(t *testing.T) {
	f, err := Front(appVhost(t), FrontOptions{TLS: TLSACME})
	if err != nil || strings.Contains(string(f.Data), "Require ip") {
		t.Errorf("front = %v\n%s", err, f.Data)
	}
}

func TestNFTablesGuardsAppPorts(t *testing.T) {
	got := string(NFTables(nil, []int{7000, 8000}).Data)
	for _, want := range []string{
		"chain input {\n        type filter hook input priority 0; policy accept;\n        iifname != \"lo\" tcp dport { 7000, 8000 } ct state new drop\n    }\n",
		"        fib daddr type local tcp dport { 7000, 8000 } meta skuid != \"apache\" reject with tcp reset\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules lack %q:\n%s", want, got)
		}
	}
	if none := string(NFTables(nil, nil).Data); strings.Contains(none, "fib") || strings.Contains(none, "input") {
		t.Errorf("rules without apps:\n%s", none)
	}
}
