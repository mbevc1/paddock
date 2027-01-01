package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

var (
	headingTag = regexp.MustCompile(`(?s)<h[23][^>]*>(.*?)</h[23]>`)
	anyTag     = regexp.MustCompile(`<[^>]*>`)
)

func headings(body string) []string {
	var out []string
	for _, m := range headingTag.FindAllStringSubmatch(body, -1) {
		out = append(out, strings.TrimSpace(anyTag.ReplaceAllString(m[1], "")))
	}
	return out
}

func siteTabs(current string) string {
	out := `<nav class="tabs" aria-label="Vhost">`
	for _, t := range []struct{ href, label string }{
		{"/vhosts/v00006", "Overview"}, {"/vhosts/v00006?tab=php", "PHP"}, {"/vhosts/v00006?tab=databases", "Databases"},
		{"/vhosts/v00006?tab=files", "Files"}, {"/vhosts/v00006?tab=mail", "Mail"}, {"/vhosts/v00006?tab=backups", "Backups"},
		{"/vhosts/v00006/logs", "Logs"},
	} {
		out += `<a href="` + t.href + `"`
		if t.label == current {
			out += ` aria-current="page"`
		}
		out += `>` + t.label + `</a>`
	}
	return out + `</nav>`
}

var tabLink = regexp.MustCompile(`<a href="(/vhosts/v\d{5}\?tab=[a-z]+)"[^>]*>(?:PHP|Databases|Files|Mail|Backups)</a>`)

// allTabs returns a vhost's page followed by every tab it offers, so a test can look for
// something, or for its absence, wherever it is shown.
func allTabs(b *browser, path string) string {
	b.h.t.Helper()
	body := b.do("GET", path, nil).Body.String()
	_, nav, _ := strings.Cut(body, `<nav class="tabs" aria-label="Vhost">`)
	nav, _, _ = strings.Cut(nav, "</nav>")
	all := body
	for _, m := range tabLink.FindAllStringSubmatch(nav, -1) {
		all += b.do("GET", m[1], nil).Body.String()
	}
	return all
}

func TestVhostTabs(t *testing.T) {
	h, b := vhostBrowser(t)
	for _, c := range []struct {
		query, current string
		want           []string
	}{
		{"", "Overview", []string{"Domains", "Certificate", "Plain HTTP", "Delete vhost"}},
		{"?tab=php", "PHP", []string{"PHP", "Limits", "Library", "Cron jobs"}},
		{"?tab=databases", "Databases", []string{"Databases", "Import and export", "Extra DB users"}},
		{"?tab=files", "Files", []string{"Files", "SFTP access", "Password", "SSH keys", "Account"}},
		{"?tab=mail", "Mail", []string{"Mail"}},
		{"?tab=backups", "Backups", []string{"Backups"}},
		{"?tab=nonsense", "Overview", []string{"Domains", "Certificate", "Plain HTTP", "Delete vhost"}},
	} {
		body := b.do("GET", "/vhosts/v00006"+c.query, nil).Body.String()
		wantBody(t, body, siteTabs(c.current))
		if got := headings(body); !slices.Equal(got, c.want) {
			t.Errorf("%q shows %q, want %q", c.query, got, c.want)
		}
	}

	storage := false
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, Status: "active", Primary: "old.example.com",
			Redirect: &ops.RedirectView{URL: "https://new.example.com/", Code: 301}, Storage: storage}}, nil
	})
	overview := []string{"Redirect", "Domains", "Certificate", "Delete vhost"}
	for _, c := range []struct {
		storage bool
		query   string
		want    []string
	}{
		{false, "", overview}, {false, "?tab=files", []string{"Private space"}},
		{false, "?tab=php", overview}, {false, "?tab=backups", overview},
		{true, "?tab=files", []string{"Private space", "Files", "SFTP access"}}, {true, "?tab=backups", []string{"Backups"}},
		{true, "?tab=mail", overview}, {true, "?tab=databases", overview},
	} {
		storage = c.storage
		body := b.do("GET", "/vhosts/v00006"+c.query, nil).Body.String()
		if got := headings(body); !slices.Equal(got, c.want) {
			t.Errorf("redirect with storage %v, %q shows %q, want %q", c.storage, c.query, got, c.want)
		}
		if got := strings.Contains(body, `?tab=backups">Backups</a>`) || strings.Contains(body, `aria-current="page">Backups</a>`); got != c.storage {
			t.Errorf("redirect with storage %v offers Backups: %v", c.storage, got)
		}
		if strings.Contains(body, "?tab=php") || strings.Contains(body, "/logs") {
			t.Error("a redirect offers a site's tabs")
		}
	}
}

func TestVhostTabReadsOnlyWhatItShows(t *testing.T) {
	h, b := vhostBrowser(t)
	for query, want := range map[string][]string{
		"":               {"vhost.get", "cert.status", "tempdomain.get"},
		"?tab=php":       {"vhost.get", "php.version.list", "cron.list"},
		"?tab=databases": {"vhost.get", "db.server.version", "db.info", "db.dumps.list", "pma.available", "dbuser.connections"},
		"?tab=files":     {"vhost.get", "files.archives.list", "host.ssh.keys"},
		"?tab=mail":      {"vhost.get", "vhost.mail.summary"},
		"?tab=backups":   {"vhost.get", "backup.vhost"},
	} {
		before := len(h.agent.calls)
		b.do("GET", "/vhosts/v00006"+query, nil)
		var got []string
		for _, c := range h.agent.calls[before:] {
			got = append(got, c.Op)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q asked the agent for %q, want %q", query, got, want)
		}
	}
}

// Every action's route names its tab, so a new one cannot drop the user on another tab.
func TestVhostActionsNameTheirTab(t *testing.T) {
	h := newHarness(t)
	rt := &Router{}
	h.srv.routes(rt)
	used := map[string]bool{}
	for _, r := range rt.routes {
		rest, ok := strings.CutPrefix(r.Pattern, "/vhosts/{id}/")
		if !ok {
			continue
		}
		action, _, _ := strings.Cut(rest, "/")
		used[action] = true
		if vhostActionTabs[action] == "" {
			t.Errorf("%s %s has no tab in vhostActionTabs", r.Method, r.Pattern)
		}
	}
	for action := range vhostActionTabs {
		if !used[action] {
			t.Errorf("vhostActionTabs names %q, which no route serves", action)
		}
	}
}

func TestVhostActionsReturnToTheirTab(t *testing.T) {
	h, b := vhostBrowser(t)
	refuse := func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "busy")
	}
	accept := func(*api.Actor, string, json.RawMessage) (any, error) { return ops.VhostResult{VhostID: "v00006"}, nil }
	h.agent.on("cron.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.CronJobView{{ID: 1, Schedule: "every 5m", Script: "a.php", Enabled: true}}, nil
	})
	for _, c := range []struct{ path, op, tab string }{
		{"/cert/acme", "cert.acme", ""},
		{"/cron/1/pause", "cron.update", "php"},
		{"/databases/shop/delete", "db.delete", "databases"},
		{"/dbusers/report/delete", "dbuser.delete", "databases"},
		{"/keys", "access.key.add", "files"},
		{"/files/delete", "files.archives.delete", "files"},
	} {
		back := "/vhosts/v00006?"
		if c.tab != "" {
			back += "tab=" + c.tab + "&"
		}
		h.agent.on(c.op, accept)
		wantRedirect(t, b.do("POST", "/vhosts/v00006"+c.path, url.Values{"key": {"k"}, "file": {"a.zip"}}), back+"flash=")
		h.agent.on(c.op, refuse)
		rec := b.do("POST", "/vhosts/v00006"+c.path, url.Values{"key": {"k"}, "file": {"a.zip"}})
		wantRedirect(t, rec, back+"error=")
		wantBody(t, b.do("GET", rec.Header().Get("Location"), nil).Body.String(), "busy")
	}

	// A job's Continue goes back to the tab too, and the private space and backups to theirs.
	job := func(*api.Actor, string, json.RawMessage) (any, error) { return api.JobResult{JobID: "j1"}, nil }
	for path, op := range map[string]string{
		"/php": "vhost.php.switch", "/databases/import": "db.import", "/files/export": "files.export",
		"/access/delete": "access.delete", "/storage/on": "vhost.storage.set",
		"/backups/20261204-030000/restore": "backup.restore", "/backups/20261204-030000/download": "backup.download",
	} {
		tab := map[string]string{"/php": "php", "/databases/import": "databases", "/backups/20261204-030000/restore": "backups"}[path]
		if tab == "" {
			tab = "files"
		}
		h.agent.on(op, job)
		rec := b.do("POST", "/vhosts/v00006"+path, url.Values{"files": {"all"}, "database": {"shop"}})
		if got, want := rec.Header().Get("Location"), "/jobs/j1?next="+url.QueryEscape("/vhosts/v00006?tab="+tab); got != want {
			t.Errorf("%s went to %q, want %q", path, got, want)
		}
	}
}

func TestVhostPasswordShowsOnItsTab(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("dbuser.password.reset", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBCredentials{User: "v00006_report", Password: "s3cret-once"}, nil
	})
	wantBody(t, b.do("POST", "/vhosts/v00006/dbusers/report/password", url.Values{}).Body.String(), "s3cret-once", siteTabs("Databases"), "Extra DB users")
	h.agent.on("access.password", func(*api.Actor, string, json.RawMessage) (any, error) { return struct{}{}, nil })
	wantBody(t, b.do("POST", "/vhosts/v00006/access/password", url.Values{}).Body.String(), "New SFTP password", siteTabs("Files"), "sftp v00006@panel.example.com")
}

// Disable and Enable sit above the tabs, so they return to whichever one is open.
func TestVhostDisableKeepsTheOpenTab(t *testing.T) {
	_, b := vhostBrowser(t)
	for path, next := range map[string]string{"": "/vhosts/v00006", "?tab=mail": "/vhosts/v00006?tab=mail"} {
		body := b.do("GET", "/vhosts/v00006"+path, nil).Body.String()
		wantBody(t, body, `<input type="hidden" name="next" value="`+next+`"><button type="submit" class="warn">Disable</button>`)
	}
}

func TestConfirmPageGoesBackToTheTab(t *testing.T) {
	h, b := vhostBrowser(t)
	h.now = h.now.Add(stepUpWindow + time.Minute)
	b.header = http.Header{"Referer": {"https://panel.example.com:8443/vhosts/v00006?tab=files&flash=old"}}
	rec := b.do("POST", "/vhosts/v00006/access/password", url.Values{"password": {"long enough password"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	wantBody(t, rec.Body.String(), `<a class="button secondary" href="/vhosts/v00006?tab=files">Back</a>`)
}
