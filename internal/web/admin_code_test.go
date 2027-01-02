package web

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

// A page's reads work without a code, so they say nothing about the admin window: the code
// boxes follow the agent's answer.
func TestCodeBoxesFollowTheAdminWindow(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	_, v := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	b := rh.adminBrowser()
	path := "/vhosts/" + v.ID
	boxes := func(page string) int { return strings.Count(b.do("GET", page, nil).Body.String(), `name="totp"`) }
	lock := func() {
		if err := rh.state.CloseAdminWindow(ctx, rh.admin.ID); err != nil {
			t.Fatal(err)
		}
	}
	pages := []string{path + "?tab=mail", path + "?tab=databases", "/admin/settings", "/admin/php"}

	lock()
	for _, page := range pages {
		if boxes(page) == 0 {
			t.Errorf("%s asks for no code while admin access is locked", page)
		}
	}

	// The code goes with the change, in one step, and opens the window.
	rec := b.do("POST", path+"/mail", url.Values{"mail": {"on"}, "totp": {rh.freshAdminCode()}})
	wantRedirect(t, rec, path+"?tab=mail&flash=Mail+is+on")
	if got, err := rh.state.GetVhost(ctx, v.N); err != nil || !got.MailEnabled {
		t.Errorf("mail after one click with a code = %v, %v", got.MailEnabled, err)
	}
	for _, page := range pages {
		if n := boxes(page); n != 0 {
			t.Errorf("%s asks for %d codes while admin access is unlocked", page, n)
		}
	}

	// An SFTP form also asks once the sign-in is no longer fresh, and only while locked.
	files := path + "?tab=files"
	lock()
	if n := boxes(files); n != 0 {
		t.Errorf("the Files tab asks for %d codes just after signing in", n)
	}
	rh.now = rh.now.Add(stepUpWindow + time.Minute)
	if boxes(files) == 0 {
		t.Error("the Files tab asks for no code after the sign-in went stale")
	}
	if err := rh.state.OpenAdminWindow(ctx, rh.admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := boxes(files); n != 0 {
		t.Errorf("the Files tab asks for %d codes while admin access is unlocked", n)
	}
}

// Asking the agent is logged there, so only a page with a code box asks.
func TestOnlyPagesWithACodeBoxAskForTheWindow(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"}}, nil
	})
	for page, want := range map[string]int{"/vhosts/v00006?tab=backups": 0, "/vhosts/v00006?tab=mail": 1} {
		before, asked := len(h.agent.calls), 0
		b.do("GET", page, nil)
		for _, c := range h.agent.calls[before:] {
			if c.Op == "owner.list" {
				asked++
			}
		}
		if asked != want {
			t.Errorf("%s asked %d times, want %d", page, asked, want)
		}
	}
}

// Without an answer from the agent the page asks for a code rather than claim to be unlocked.
func TestCodeBoxShowsWhenTheAgentCannotAnswer(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "no answer")
	})
	wantBody(t, b.do("GET", "/admin/php", nil).Body.String(), `name="totp"`)
}
