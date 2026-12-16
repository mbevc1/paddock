package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestSettingsPageSetsTheTempDomain(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	domain := ""
	var sites []ops.VhostView
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.TempDomainView{Domain: domain}, nil })
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return sites, nil })
	var sent []string
	h.agent.on("tempdomain.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return nil, nil
	})

	page := admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<a href="/admin/settings" aria-current="page">Settings</a>`, `<h2>Temporary names <span class="badge">off</span></h2>`,
		`<form method="post" action="/admin/settings/tempdomain" class="inline">`, `<input name="domain" value="" placeholder="staging.example.net"`)
	if strings.Contains(page, "Turn off") {
		t.Error("the page offers to turn off temporary names that are off")
	}

	wantRedirect(t, admin.do("POST", "/admin/settings/tempdomain", url.Values{"domain": {" Staging.example.net "}}),
		"/admin/settings?flash=Temporary+names+now+use+staging.example.net.")
	domain = "staging.example.net"
	page = admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<span class="badge active">on</span>`, `Temporary names are made under <code>staging.example.net</code>.`,
		`<input name="domain" value="staging.example.net"`, `<button type="submit" name="action" value="clear" class="danger" formnovalidate data-confirm="Turn temporary names off?`)
	wantRedirect(t, admin.do("POST", "/admin/settings/tempdomain", url.Values{"action": {"clear"}, "domain": {"staging.example.net"}}),
		"/admin/settings?flash=Temporary+names+are+off.")
	if want := []string{`{"domain":"Staging.example.net"}`, `{"domain":""}`}; !slices.Equal(sent, want) {
		t.Errorf("agent got %q, want %q", sent, want)
	}

	sites = []ops.VhostView{{ID: "v00001", Primary: "shop.example.com", TempName: "k3x9q2m7ab.staging.example.net"}}
	page = admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<a href="/vhosts/v00001">shop.<wbr>example.<wbr>com</a> <code class="muted">k3x9q2m7ab.staging.example.net</code><button type="button" class="copy-icon" data-copy="k3x9q2m7ab.staging.example.net"`)
	if strings.Contains(page, `action="/admin/settings/tempdomain"`) {
		t.Error("the domain can be changed while a site uses it")
	}

	h.agent.on("tempdomain.set", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "1 sites use a temporary name; turn their temporary names off first")
	})
	rec := admin.do("POST", "/admin/settings/tempdomain", url.Values{"domain": {"other.example.net"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "/admin/settings?error=") {
		t.Errorf("refused change = %d %s", rec.Code, loc)
	}
}

func TestOwnersHaveNoSettingsPage(t *testing.T) {
	h, b := redirectHarness(t)
	before := len(h.agent.calls)
	for _, r := range []struct{ method, path string }{{"GET", "/admin/settings"}, {"POST", "/admin/settings/tempdomain"}} {
		if rec := b.do(r.method, r.path, url.Values{"domain": {"x.example.net"}}); rec.Code != http.StatusNotFound {
			t.Errorf("owner %s %s = %d, want 404", r.method, r.path, rec.Code)
		}
	}
	for _, c := range h.agent.calls[before:] {
		t.Errorf("a refused page reached the agent: %s", c.Op)
	}
}

func siteDetail(temp string) ops.VhostDetail {
	return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00001", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com",
		Aliases: []string{"www.shop.example.com"}, TempName: temp}}
}

func TestVhostPageTempNameSwitch(t *testing.T) {
	h, b := redirectHarness(t)
	detail := siteDetail("")
	domain := ""
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return detail, nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.3"}, nil })
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.TempDomainView{Domain: domain}, nil })

	if page := b.do("GET", "/vhosts/v00001", nil).Body.String(); strings.Contains(page, "Temporary name") {
		t.Error("the page offers a temporary name with no temporary domain set")
	}
	domain = "staging.example.net"
	page := b.do("GET", "/vhosts/v00001", nil).Body.String()
	wantBody(t, page, `<h3>Temporary name</h3>`, `random name under <code>staging.example.net</code>`,
		`<form method="post" action="/vhosts/v00001/tempname/on" class="inline">`)

	detail = siteDetail("k3x9q2m7ab.staging.example.net")
	page = b.do("GET", "/vhosts/v00001", nil).Body.String()
	wantBody(t, page, `<h3>Temporary name <span class="badge suspended">on</span></h3>`,
		`Served only at <a href="https://k3x9q2m7ab.staging.example.net/" rel="noopener noreferrer"><code>k3x9q2m7ab.staging.example.net</code></a><button type="button" class="copy-icon" data-copy="k3x9q2m7ab.staging.example.net" title="Copy" aria-label="Copy k3x9q2m7ab.staging.example.net" hidden>`,
		` · <span class="badge suspended" title="Served only at k3x9q2m7ab.staging.example.net">temporary name</span></p>`,
		`<form method="post" action="/vhosts/v00001/tempname/off" class="inline" data-confirm="Serve shop.example.com under its own domains again?`)

	var sent []string
	h.agent.on("vhost.tempname.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return nil, nil
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00001/tempname/on", url.Values{}),
		"/vhosts/v00001?flash=The+site+is+served+at+its+temporary+name%3B+its+certificate+arrives+within+a+few+minutes.")
	b.do("POST", "/vhosts/v00001/tempname/off", url.Values{})
	if want := []string{`{"vhost_id":"v00001","on":true}`, `{"vhost_id":"v00001","on":false}`}; !slices.Equal(sent, want) {
		t.Errorf("agent got %q, want %q", sent, want)
	}
	h.agent.on("vhost.tempname.set", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "vhost v00001 uses an uploaded certificate; switch it to Let's Encrypt first")
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00001/tempname/on", url.Values{}),
		"/vhosts/v00001?error=vhost+v00001+uses+an+uploaded+certificate%3B+switch+it+to+Let%27s+Encrypt+first")
}

// A redirect has nothing to stage, so its page neither offers a temporary name nor asks for the
// temporary domain.
func TestRedirectPageHasNoTempName(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return redirectDetail(), nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.3"}, nil })
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.TempDomainView{Domain: "staging.example.net"}, nil
	})
	if page := b.do("GET", "/vhosts/v00001", nil).Body.String(); strings.Contains(page, "Temporary name") {
		t.Error("a redirect's page offers a temporary name")
	}
	for _, c := range h.agent.calls {
		if c.Op == "tempdomain.get" {
			t.Error("a redirect's page asked for the temporary domain")
		}
	}
}

func TestVhostListMarksTempNames(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{siteDetail("k3x9q2m7ab.staging.example.net").VhostView}, nil
	})
	wantBody(t, b.do("GET", "/vhosts", nil).Body.String(),
		`<code class="muted id">v00001</code> <span class="badge suspended" title="Served only at k3x9q2m7ab.staging.example.net">temporary name</span>`)
}
