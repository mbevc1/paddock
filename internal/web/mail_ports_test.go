package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestSettingsPageSwitchesOutsideMailServices(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.TempDomainView{}, nil })
	view := ops.MailPortsView{Enabled: true, SELinux: true, Current: true}
	h.agent.on("mail.ports.get", func(*api.Actor, string, json.RawMessage) (any, error) { return view, nil })
	var sent []string
	h.agent.on("mail.ports.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})

	page := admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<h2>Outside mail services <span class="badge active">on</span></h2>`,
		`<form method="post" action="/admin/settings/mailports" class="inline"`,
		`<input type="hidden" name="enabled" value="off">`, `class="warn">Turn off</button>`)
	if strings.Contains(page, "not as set") {
		t.Error("a boolean that matches the setting is reported as differing")
	}

	rec := admin.do("POST", "/admin/settings/mailports", url.Values{"enabled": {"off"}})
	if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fsettings" {
		t.Errorf("turning it off went to %q", got)
	}
	admin.do("POST", "/admin/settings/mailports", url.Values{"enabled": {"on"}})
	if len(sent) != 2 || sent[0] != `{"enabled":false}` || sent[1] != `{"enabled":true}` {
		t.Errorf("the agent got %q", sent)
	}

	view = ops.MailPortsView{Enabled: false, SELinux: true, Current: true}
	wantBody(t, admin.do("GET", "/admin/settings", nil).Body.String(),
		`<h2>Outside mail services <span class="badge">off</span></h2>`, `class="go">Turn on</button>`,
		"httpd_can_sendmail</code> is on, not as set")

	view = ops.MailPortsView{Enabled: true}
	wantBody(t, admin.do("GET", "/admin/settings", nil).Body.String(), "This server has no SELinux")

	h.agent.on("mail.ports.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "state.db busy")
	})
	if rec := admin.do("GET", "/admin/settings", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "Outside mail services") {
		t.Errorf("an unreadable setting broke the page: %d", rec.Code)
	}
}
