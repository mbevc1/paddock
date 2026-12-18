package web

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// pmaHarness is an admin browser whose resolver knows the names in dns.
func pmaHarness(t *testing.T, view ops.PMAView, dns map[string][]string) (*harness, *browser) {
	t.Helper()
	h, b := adminOverviewHarness(t)
	h.srv.resolve = func(_ context.Context, host string) ([]string, error) {
		if a, ok := dns[host]; ok {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	h.agent.on("pma.status", func(*api.Actor, string, json.RawMessage) (any, error) { return view, nil })
	return h, b
}

func wantBody(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
}

func TestPMAPageBeforeEnabling(t *testing.T) {
	_, b := pmaHarness(t, ops.PMAView{}, map[string][]string{"panel.example.com": {"192.0.2.10"}})
	body := b.do("GET", "/admin/phpmyadmin", nil).Body.String()
	wantBody(t, body,
		`<a href="/admin/phpmyadmin" aria-current="page">phpMyAdmin</a>`,
		`<span class="badge">disabled</span>`,
		`<span class="badge failed">no record</span>`,
		`<pre class="wrap"><code>db.panel.example.com.  CNAME  panel.example.com.</code></pre>`,
		`(192.0.2.10)`,
		`<input name="hostname" value="db.panel.example.com" required`,
		`<button type="submit" name="action" value="enable" class="go">Enable</button>`,
		`<button type="submit" name="action" value="check" class="secondary">Check now</button>`,
	)
	for _, unwanted := range []string{`value="update"`, `value="rollback"`, `value="disable"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("page offers %s", unwanted)
		}
	}
}

func TestPMAPageEnabled(t *testing.T) {
	checked := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	view := ops.PMAView{Enabled: true, Hostname: "db.panel.example.com", PHPVersion: "8.4", Current: "5.2.3",
		Previous: "5.2.2", Latest: "5.2.4", UpdateAvailable: true, NewerMajor: "6.0.0", CheckedAt: &checked,
		Cert: &ops.CertStatus{Source: state.CertACME, NotAfter: &notAfter}}
	_, b := pmaHarness(t, view, map[string][]string{
		"panel.example.com": {"192.0.2.10", "2001:db8::10"}, "db.panel.example.com": {"2001:db8::10"},
	})
	body := b.do("GET", "/admin/phpmyadmin", nil).Body.String()
	wantBody(t, body,
		`<span class="badge active">enabled</span>`,
		`<a href="https://db.panel.example.com/">db.panel.example.com</a>`,
		`<span class="badge active">points here</span>`,
		`<span class="badge active">valid until 2027-03-01</span>`,
		`<input type="hidden" name="hostname" value="db.panel.example.com">`,
		`value="disable" class="warn">Disable</button>`,
		`5.2.4 <span class="badge warn">update available</span>`,
		`<td>2026-12-01 03:00 UTC</td>`,
		`<button type="submit" name="action" value="update">Update to 5.2.4</button>`,
		`value="rollback" class="warn">Roll back to 5.2.2</button>`,
		`phpMyAdmin 6.0.0 is out.`,
	)
	if strings.Contains(body, "CNAME") {
		t.Error("the DNS record is shown although the name points here")
	}
}

func TestPMAPageDNSElsewhere(t *testing.T) {
	_, b := pmaHarness(t, ops.PMAView{}, map[string][]string{
		"panel.example.com": {"192.0.2.10"}, "db.panel.example.com": {"198.51.100.7"},
	})
	wantBody(t, b.do("GET", "/admin/phpmyadmin", nil).Body.String(), `<span class="badge failed">points elsewhere</span> 198.51.100.7`)
}

func TestPMAActions(t *testing.T) {
	h, b := pmaHarness(t, ops.PMAView{}, nil)
	asked := map[string]string{}
	for _, op := range []string{"pma.enable", "pma.disable", "pma.update", "pma.rollback"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			asked[op] = string(raw)
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	h.agent.on("pma.check", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		asked["pma.check"] = string(raw)
		return ops.PMAView{}, nil
	})
	for action, op := range map[string]string{"enable": "pma.enable", "disable": "pma.disable", "update": "pma.update", "rollback": "pma.rollback"} {
		rec := b.do("POST", "/admin/phpmyadmin", url.Values{"action": {action}, "hostname": {"pma.example.com"}})
		if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fphpmyadmin" {
			t.Errorf("%s went to %q", action, got)
		}
		if _, ok := asked[op]; !ok {
			t.Errorf("%s did not call %s", action, op)
		}
	}
	if got := asked["pma.enable"]; got != `{"hostname":"pma.example.com","panel_host":"panel.example.com"}` {
		t.Errorf("enable asked %s", got)
	}
	if rec := b.do("POST", "/admin/phpmyadmin", url.Values{"action": {"check"}}); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/phpmyadmin" {
		t.Errorf("check = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, ok := asked["pma.check"]; !ok {
		t.Error("check did not call pma.check")
	}
}

func TestPMAPageIsForAdmins(t *testing.T) {
	_, b := vhostBrowser(t)
	if rec := b.do("GET", "/admin/phpmyadmin", nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("an owner got the phpMyAdmin page: %d", rec.Code)
	}
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/admin/phpmyadmin"`) {
		t.Error("an owner sees the phpMyAdmin tab")
	}
}

func TestPMAPageWarnsAboutMissingPHP(t *testing.T) {
	_, b := pmaHarness(t, ops.PMAView{NeedsPHP: ">=7.2,<8.4", PHPMissing: true}, nil)
	wantBody(t, b.do("GET", "/admin/phpmyadmin", nil).Body.String(),
		`<span class="muted">(phpMyAdmin supports &gt;=7.2,&lt;8.4)</span> <span class="badge failed">none installed</span>`,
		`<p class="banner">No installed PHP version is in the range phpMyAdmin supports (&gt;=7.2,&lt;8.4). Install one on the <a href="/admin/php">PHP page</a> before enabling.</p>`)

	_, b = pmaHarness(t, ops.PMAView{Enabled: true, Hostname: "db.panel.example.com", Current: "5.2.3", Latest: "5.2.4",
		UpdateAvailable: true, UpdatePHPMissing: true}, nil)
	body := b.do("GET", "/admin/phpmyadmin", nil).Body.String()
	wantBody(t, body, `phpMyAdmin 5.2.4 needs a PHP version that is not installed.`)
	if strings.Contains(body, `value="update"`) {
		t.Error("the page offers an update that would fail for want of PHP")
	}
}

func TestPMAPageShowsAStagedCertificate(t *testing.T) {
	view := ops.PMAView{Enabled: true, Hostname: "db.panel.example.com", Cert: &ops.CertStatus{Source: state.CertACME, Staged: true}}
	_, b := pmaHarness(t, view, nil)
	wantBody(t, b.do("GET", "/admin/phpmyadmin", nil).Body.String(), `<span class="badge">issued, activating</span>`)
}
