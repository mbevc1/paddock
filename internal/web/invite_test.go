package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

var inviteLink = regexp.MustCompile(`https://panel\.example\.com:8443/invite\?token=([A-Za-z0-9_-]{43})`)

// invite adds username to owner 3 with an invitation and returns the token from the link shown.
func invite(t *testing.T, admin *browser, username string) string {
	t.Helper()
	rec := admin.do("POST", "/admin/owners/3/users", url.Values{"username": {username}, "invite": {"on"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("invite %s = %d %s", username, rec.Code, rec.Header().Get("Location"))
	}
	m := inviteLink.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no invitation link shown:\n%s", rec.Body.String())
	}
	wantBody(t, rec.Body.String(), "Shown only once", "expires 2026-11-20 12:00 UTC")
	return m[1]
}

func TestInvitingAnOwnerUser(t *testing.T) {
	ctx := context.Background()
	h, admin, calls := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	token := invite(t, admin, "bob")
	if want := `{"owner_id":3,"username":"bob","generated":false,"must_change":false,"invited":true}`; len(calls["owner.user.create"]) != 1 || calls["owner.user.create"][0] != want {
		t.Errorf("owner.user.create calls = %v, want %s", calls["owner.user.create"], want)
	}
	bob, err := h.store.GetUserByName(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if bob.MustChangePassword || bob.Disabled {
		t.Errorf("invited bob = %+v", bob)
	}
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(),
		`<span class="badge warn" title="Expires 2026-11-20 12:00 UTC">invited</span>`,
		fmt.Sprintf(`action="/admin/owners/3/users/%d/invite"`, bob.ID))

	// Until the invitation is accepted, no password signs bob in.
	for _, pw := range []string{"", ownerPassword} {
		if rec := h.browser().login("bob", pw); rec.Code == http.StatusSeeOther {
			t.Errorf("bob signed in with %q before accepting", pw)
		}
	}

	visitor := h.browser()
	rec := visitor.do("GET", "/invite?token="+token, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("invitation page = %d, cache %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	wantBody(t, rec.Body.String(), "<code>bob</code>", `<input type="hidden" name="token" value="`+token+`">`, `action="/invite"`)

	for _, bad := range []url.Values{
		{"token": {token}, "password": {"short"}, "confirm": {"short"}},
		{"token": {token}, "password": {"Correct-Horse-7Battery"}, "confirm": {"Correct-Horse-7Batterz"}},
	} {
		if rec := visitor.do("POST", "/invite", bad); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `class="error"`) {
			t.Errorf("a bad password = %d", rec.Code)
		}
	}
	accept := url.Values{"token": {token}, "password": {"Correct-Horse-7Battery"}, "confirm": {"Correct-Horse-7Battery"}}
	wantRedirect(t, visitor.do("POST", "/invite", accept), "/login?flash=")
	h.srv.limiter = newLimiter(h.srv.now) // the refused sign-ins above made bob wait
	wantRedirect(t, h.browser().login("bob", "Correct-Horse-7Battery"), "/")
	if rec := visitor.do("POST", "/invite", accept); rec.Code != http.StatusNotFound {
		t.Errorf("a used link = %d, want 404", rec.Code)
	}
	if rec := visitor.do("GET", "/invite?token="+token, nil); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "not valid") {
		t.Errorf("a used link's page = %d", rec.Code)
	}
	if body := admin.do("GET", "/admin/owners/3", nil).Body.String(); strings.Contains(body, ">invited</span>") {
		t.Error("bob is still shown as invited")
	}
}

func TestInvitationsExpireAndCanBeRenewed(t *testing.T) {
	ctx := context.Background()
	h, admin, calls := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	old := invite(t, admin, "bob")
	bob, _ := h.store.GetUserByName(ctx, "bob")

	// Expire it in the store: moving the clock 72 hours would end the admin's session too.
	if err := h.store.SetInvitation(ctx, bob.ID, inviteHash(old), h.now); err != nil {
		t.Fatal(err)
	}
	if rec := h.browser().do("GET", "/invite?token="+old, nil); rec.Code != http.StatusNotFound {
		t.Errorf("an expired link = %d, want 404", rec.Code)
	}
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(), `<span class="badge failed">invitation expired</span>`)

	rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/invite", bob.ID), url.Values{})
	m := inviteLink.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || m == nil {
		t.Fatalf("new link = %d", rec.Code)
	}
	if want := fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"bob"}`, bob.ID); len(calls["owner.user.invite"]) != 1 || calls["owner.user.invite"][0] != want {
		t.Errorf("owner.user.invite calls = %v", calls["owner.user.invite"])
	}
	if rec := h.browser().do("GET", "/invite?token="+m[1], nil); rec.Code != http.StatusOK {
		t.Errorf("the new link = %d", rec.Code)
	}

	// Resetting the password instead cancels the invitation.
	h.agent.on("owner.user.password.reset", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, nil })
	if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", bob.ID), url.Values{"password": {"Correct-Horse-7Battery"}}); rec.Code != http.StatusSeeOther && rec.Code != http.StatusOK {
		t.Fatalf("password reset = %d", rec.Code)
	}
	if rec := h.browser().do("GET", "/invite?token="+m[1], nil); rec.Code != http.StatusNotFound {
		t.Errorf("the link after a password reset = %d, want 404", rec.Code)
	}

	alice, _ := h.store.GetUserByName(ctx, "alice")
	if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/invite", alice.ID), url.Values{}); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("a new link for a user who already signs in = %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestInviteRefusesAPasswordAndBadTokens(t *testing.T) {
	h, admin, _ := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	rec := admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"bob"}, "invite": {"on"}, "password": {"Correct-Horse-7Battery"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("an invitation with a password = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	visitor := h.browser()
	for _, path := range []string{"/invite", "/invite?token=", "/invite?token=nope"} {
		if rec := visitor.do("GET", path, nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
	for range 10 {
		visitor.do("POST", "/invite", url.Values{"token": {"nope"}, "password": {"Correct-Horse-7Battery"}, "confirm": {"Correct-Horse-7Battery"}})
	}
	if rec := visitor.do("POST", "/invite", url.Values{"token": {"nope"}}); !strings.Contains(rec.Body.String(), "Too many") {
		t.Errorf("guessing tokens is not slowed down: %d", rec.Code)
	}
}
