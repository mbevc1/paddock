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

func TestSettingsPageSetsTheMailRelay(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.TempDomainView{}, nil })
	var sent []string
	h.agent.on("mail.relay.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return nil, nil
	})

	page := admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<h2>Mail relay <span class="badge">off</span></h2>`,
		`<form method="post" action="/admin/settings/mail" class="inline">`,
		`<input name="host" value="" placeholder="smtp.example.net" required maxlength="253" autocomplete="off">`,
		`<input type="number" name="port" value="587" min="1" max="65535" required>`,
		`<option value="starttls" selected>STARTTLS</option>`, `<option value="tls">TLS</option>`,
		`<input type="password" name="password" value="" maxlength="256" autocomplete="new-password">`)
	if strings.Contains(page, `action="/admin/settings/mail/test"`) {
		t.Error("offers a test message with no relay set")
	}

	wantRedirect(t, admin.do("POST", "/admin/settings/mail", url.Values{"host": {" smtp.example.net "}, "port": {"465"}, "tls": {"tls"},
		"username": {" apikey "}, "password": {" pass with spaces "}, "from": {" paddock@panel.example.com "}}),
		"/admin/settings?flash=Paddock+sends+mail+through+smtp.example.net.")
	want := `{"host":"smtp.example.net","port":465,"tls":"tls","username":"apikey","password":" pass with spaces ","from":"paddock@panel.example.com"}`
	if len(sent) != 1 || sent[0] != want {
		t.Errorf("agent got %q, want %q", sent, want)
	}
	rec := admin.do("POST", "/admin/settings/mail", url.Values{"host": {"smtp.example.net"}, "port": {"x"}, "tls": {"tls"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "/admin/settings?error=") || len(sent) != 1 {
		t.Errorf("a port that is not a number = %d %s, agent got %q", rec.Code, loc, sent)
	}
	wantRedirect(t, admin.do("POST", "/admin/settings/mail", url.Values{"action": {"clear"}, "host": {"smtp.example.net"}}),
		"/admin/settings?flash=Paddock+has+no+mail+relay+now.")
	if len(sent) != 2 || sent[1] != `{"host":"","port":0,"tls":"","username":"","password":"","from":""}` {
		t.Errorf("turning off sent %q", sent)
	}

	h.agent.on("mail.relay.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.MailRelayView{Host: "smtp.example.net", Port: 465, TLS: "tls", Username: "apikey", PasswordSet: true, From: "paddock@panel.example.com"}, nil
	})
	page = admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<h2>Mail relay <span class="badge active">on</span></h2>`,
		`<input type="number" name="port" value="465" min="1" max="65535" required>`, `<option value="tls" selected>TLS</option>`,
		`<input type="password" name="password" value="" maxlength="256" autocomplete="new-password" placeholder="Stored; leave empty to keep">`,
		`<form method="post" action="/admin/settings/mail/test" class="inline">`, `<input type="email" name="to" required`)

	var tests []string
	h.agent.on("mail.relay.test", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		tests = append(tests, string(raw))
		return nil, nil
	})
	wantRedirect(t, admin.do("POST", "/admin/settings/mail/test", url.Values{"to": {" admin@example.org "}}),
		"/admin/settings?flash=Test+message+sent+to+admin%40example.org.")
	if !slices.Equal(tests, []string{`{"to":"admin@example.org"}`}) {
		t.Errorf("agent got %q", tests)
	}
	h.agent.on("mail.relay.test", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "test message not sent: relay refused the login: 535 5.7.8 credentials invalid")
	})
	rec = admin.do("POST", "/admin/settings/mail/test", url.Values{"to": {"admin@example.org"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "535") {
		t.Errorf("a refused test = %d %s, want the relay's reply", rec.Code, loc)
	}
}

func TestOwnersCannotSetTheMailRelay(t *testing.T) {
	h, b := redirectHarness(t)
	before := len(h.agent.calls)
	for _, path := range []string{"/admin/settings/mail", "/admin/settings/mail/test"} {
		if rec := b.do("POST", path, url.Values{"host": {"smtp.example.net"}, "to": {"a@example.org"}}); rec.Code != http.StatusNotFound {
			t.Errorf("owner POST %s = %d, want 404", path, rec.Code)
		}
	}
	for _, c := range h.agent.calls[before:] {
		t.Errorf("a refused request reached the agent: %s", c.Op)
	}
}
