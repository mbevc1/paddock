package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestAdminMenu(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/admin/php", nil).Body.String()
	nav := body[strings.Index(body, "<nav>"):strings.Index(body, "</nav>")]
	for _, want := range []string{`<a href="/admin/owners">Users</a>`, `<a href="/admin/status" aria-current="page">Server</a>`, `<a href="/admin/audit">Audit</a>`} {
		if !strings.Contains(nav, want) {
			t.Errorf("menu lacks %q:\n%s", want, nav)
		}
	}
	for _, gone := range []string{">PHP<", ">Backups<", ">Admins<", ">Notifications"} {
		if strings.Contains(nav, gone) {
			t.Errorf("the top menu still lists %s", gone)
		}
	}
	wantBody(t, body,
		`<nav class="tabs" aria-label="Section"><a href="/admin/status">Status</a><a href="/admin/php" aria-current="page">PHP</a><a href="/admin/database">Database</a><a href="/admin/phpmyadmin">phpMyAdmin</a><a href="/admin/backups">Backups</a><a href="/admin/settings">Settings</a></nav>`,
		`<a class="bell" href="/notifications" title="Notifications">`,
		`<span class="visually-hidden">Notifications</span> <span id="unread" data-stream="/notifications/stream">`,
	)

	body = b.do("GET", "/admin/admins", nil).Body.String()
	wantBody(t, body, `<a href="/admin/owners" aria-current="page">Users</a>`,
		`<nav class="tabs" aria-label="Section"><a href="/admin/owners">Owners</a><a href="/admin/admins" aria-current="page">Admins</a><a href="/admin/sessions">Sessions</a></nav>`)
	if body := b.do("GET", "/admin/audit", nil).Body.String(); strings.Contains(body, `class="tabs"`) {
		t.Error("the audit page, in no section, shows tabs")
	}
}

func TestOwnerMenu(t *testing.T) {
	_, b := vhostBrowser(t)
	body := b.do("GET", "/notifications", nil).Body.String()
	nav := body[strings.Index(body, "<nav>"):strings.Index(body, "</nav>")]
	if strings.Contains(nav, ">Users<") || strings.Contains(nav, ">Server<") || strings.Contains(nav, ">Audit<") {
		t.Errorf("an owner sees admin sections:\n%s", nav)
	}
	wantBody(t, body, `<a class="bell" href="/notifications" aria-current="page" title="Notifications">`)
	if strings.Contains(body, `class="tabs"`) {
		t.Error("an owner sees section tabs")
	}
}

func TestOpenWindowHidesTOTPFields(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("pma.status", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.PMAView{}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	for _, path := range []string{"/admin/owners", "/admin/owners/3", "/admin/php", "/admin/phpmyadmin"} {
		rec := b.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d", path, rec.Code)
			continue
		}
		if body := rec.Body.String(); strings.Contains(body, `name="totp"`) {
			t.Errorf("%s asks for a TOTP code while the admin window is open", path)
		}
	}
}
