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

func TestSettingsPageSetsLogRotation(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("tempdomain.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.TempDomainView{}, nil })
	var sent []string
	h.agent.on("logrotation.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return nil, nil
	})

	page := admin.do("GET", "/admin/settings", nil).Body.String()
	wantBody(t, page, `<h2>Site logs</h2>`, `<form method="post" action="/admin/settings/logs" class="inline">`,
		`<input type="number" name="keep_days" value="30" min="1" max="365" required>`,
		`<input type="number" name="rotate_mb" value="100" min="1" max="10240" required>`)

	wantRedirect(t, admin.do("POST", "/admin/settings/logs", url.Values{"keep_days": {" 14 "}, "rotate_mb": {"250"}}),
		"/admin/settings?flash=Site+logs+are+now+kept+for+14+days+and+rotated+at+250+MB.")
	if want := []string{`{"keep_days":14,"rotate_mb":250}`}; !slices.Equal(sent, want) {
		t.Errorf("agent got %q, want %q", sent, want)
	}
	for _, bad := range []url.Values{{"keep_days": {"x"}, "rotate_mb": {"100"}}, {"keep_days": {"30"}}} {
		rec := admin.do("POST", "/admin/settings/logs", bad)
		if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "/admin/settings?error=") {
			t.Errorf("%v = %d %s, want an error", bad, rec.Code, loc)
		}
	}
	if len(sent) != 1 {
		t.Errorf("a form that is not two numbers reached the agent: %q", sent)
	}
	h.agent.on("logrotation.set", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInvalidArgument, "logs must be kept for 1 to 365 days, not 400")
	})
	rec := admin.do("POST", "/admin/settings/logs", url.Values{"keep_days": {"400"}, "rotate_mb": {"100"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "/admin/settings?error=") {
		t.Errorf("refused change = %d %s", rec.Code, loc)
	}
}

func TestOwnersCannotSetLogRotation(t *testing.T) {
	h, b := redirectHarness(t)
	before := len(h.agent.calls)
	if rec := b.do("POST", "/admin/settings/logs", url.Values{"keep_days": {"1"}, "rotate_mb": {"1"}}); rec.Code != http.StatusNotFound {
		t.Errorf("owner POST = %d, want 404", rec.Code)
	}
	for _, c := range h.agent.calls[before:] {
		t.Errorf("a refused request reached the agent: %s", c.Op)
	}
}
