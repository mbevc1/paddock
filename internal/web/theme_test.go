package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/web/store"
)

func TestThemeChoice(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)

	page := b.do("GET", "/notifications", nil).Body.String()
	if strings.Contains(page, "data-theme") {
		t.Error("a browser without a choice gets a forced theme")
	}
	wantBody(t, page, `value="system" title="System theme" aria-pressed="true"`, `name="next" value="/notifications"`)

	wantRedirect(t, b.do("POST", "/theme", url.Values{"theme": {"dark"}, "next": {"/notifications"}}), "/notifications")
	if b.theme != "dark" {
		t.Fatalf("theme cookie = %q", b.theme)
	}
	wantBody(t, b.do("GET", "/notifications", nil).Body.String(), `<html lang="en" data-theme="dark">`, `value="dark" title="Dark theme" aria-pressed="true"`)

	wantRedirect(t, b.do("POST", "/theme", url.Values{"theme": {"system"}, "next": {"/notifications"}}), "/notifications")
	if b.theme != "" {
		t.Errorf("system kept the cookie %q", b.theme)
	}
	if rec := b.do("POST", "/theme", url.Values{"theme": {"sepia"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown theme = %d", rec.Code)
	}

	b.theme = "<script>"
	if strings.Contains(b.do("GET", "/notifications", nil).Body.String(), "data-theme") {
		t.Error("an unknown cookie value reached the page")
	}
}
