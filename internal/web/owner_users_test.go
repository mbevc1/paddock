package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/web/store"
)

func ownerUsersHarness(t *testing.T, disabled bool) (*harness, *browser, map[string][]string) {
	t.Helper()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd", Disabled: disabled}, nil
	})
	calls := map[string][]string{}
	for _, op := range []string{"owner.user.create", "owner.user.remove", "owner.user.disable", "owner.user.enable"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			calls[op] = append(calls[op], string(raw))
			return nil, nil
		})
	}
	return h, admin, calls
}

func TestAdminAddsAnOwnerUser(t *testing.T) {
	ctx := context.Background()
	h, admin, calls := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(), `action="/admin/owners/3/users"`)

	rec := admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"bob"}, "request_reset": {"on"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("add bob = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	body := rec.Body.String()
	wantBody(t, body, "Shown only once.")
	bob, err := h.store.GetUserByName(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if bob.OwnerID != 3 || bob.Role != store.RoleOwner || !bob.TOTPRequired || !bob.MustChangePassword || bob.Disabled {
		t.Errorf("bob = %+v", bob)
	}
	if want := `{"owner_id":3,"username":"bob","generated":true,"must_change":true}`; len(calls["owner.user.create"]) != 1 || calls["owner.user.create"][0] != want {
		t.Errorf("owner.user.create calls = %v, want %s", calls["owner.user.create"], want)
	}
	shown := false
	for _, line := range strings.Split(body, "<code") {
		if i := strings.Index(line, ">"); i >= 0 {
			if j := strings.Index(line[i:], "</code>"); j > 0 {
				if ok, _, _ := auth.VerifyPassword(line[i+1:i+j], bob.PasswordHash); ok {
					shown = true
				}
			}
		}
	}
	if !shown {
		t.Error("the generated password is not on the page")
	}

	wantRedirect(t, admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"carol"}, "password": {"Correct-Horse-7Battery"}}), "/admin/owners/3?flash=")
	carol, err := h.store.GetUserByName(ctx, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if carol.MustChangePassword {
		t.Error("carol must change a password the admin chose although no reset was requested")
	}
	if ok, _, _ := auth.VerifyPassword("Correct-Horse-7Battery", carol.PasswordHash); !ok {
		t.Error("carol's password is not the one the admin chose")
	}
	if strings.Contains(strings.Join(calls["owner.user.create"], ""), "Correct-Horse") {
		t.Error("the agent was sent the password")
	}

	for name, form := range map[string]url.Values{
		"taken":   {"username": {"alice"}},
		"invalid": {"username": {"Not Valid"}},
		"weak":    {"username": {"dave"}, "password": {"short"}},
	} {
		rec := admin.do("POST", "/admin/owners/3/users", form)
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	if n := len(calls["owner.user.create"]); n != 2 {
		t.Errorf("owner.user.create called %d times, want 2", n)
	}
}

func TestUserAddedToADisabledOwnerIsDisabled(t *testing.T) {
	ctx := context.Background()
	h, admin, _ := ownerUsersHarness(t, true)
	h.user("alice", store.RoleOwner, 3)
	admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"bob"}, "password": {"Correct-Horse-7Battery"}})
	bob, err := h.store.GetUserByName(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if !bob.Disabled || bob.UserDisabled {
		t.Errorf("bob under a disabled owner: Disabled %v, UserDisabled %v; want disabled with the owner", bob.Disabled, bob.UserDisabled)
	}
}

func TestAdminDisablesAndRemovesOneOwnerUser(t *testing.T) {
	ctx := context.Background()
	h, admin, calls := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	mallory := h.user("mallory", store.RoleOwner, 4)
	bobs := h.browser()
	wantRedirect(t, bobs.login("bob", ownerPassword), "/")
	user := func(u store.User, action string) string {
		return fmt.Sprintf("/admin/owners/3/users/%d/%s", u.ID, action)
	}

	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	for _, want := range []string{user(bob, "disable"), user(bob, "remove"), user(alice, "remove")} {
		wantBody(t, page, `action="`+want+`"`)
	}

	wantRedirect(t, admin.do("POST", user(bob, "disable"), url.Values{}), "/admin/owners/3?flash=")
	if got, _ := h.store.GetUser(ctx, bob.ID); !got.UserDisabled || !got.Disabled {
		t.Errorf("bob after disable = %+v", got)
	}
	if got, _ := h.store.GetUser(ctx, alice.ID); got.Disabled {
		t.Error("disabling bob disabled alice")
	}
	wantRedirect(t, bobs.do("GET", "/dashboard", nil), "/login")
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(), `action="`+user(bob, "enable")+`"`)
	if rec := h.browser().login("bob", ownerPassword); rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == "/" {
		t.Error("disabled bob signed in")
	}

	wantRedirect(t, admin.do("POST", user(bob, "enable"), url.Values{}), "/admin/owners/3?flash=")
	if got, _ := h.store.GetUser(ctx, bob.ID); got.Disabled {
		t.Errorf("bob after enable = %+v", got)
	}

	wantRedirect(t, admin.do("POST", user(bob, "remove"), url.Values{}), "/admin/owners/3?flash=")
	if _, err := h.store.GetUser(ctx, bob.ID); err == nil {
		t.Error("bob is still there after removal")
	}
	page = admin.do("GET", "/admin/owners/3", nil).Body.String()
	if strings.Contains(page, user(alice, "remove")) {
		t.Error("the owner's last user is offered for removal")
	}
	if rec := admin.do("POST", user(alice, "remove"), url.Values{}); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("removing the last user: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.store.GetUser(ctx, alice.ID); err != nil {
		t.Error("the owner's last user was removed")
	}
	for _, action := range []string{"disable", "enable", "remove"} {
		if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/%s", mallory.ID, action), url.Values{}); rec.Code != http.StatusNotFound {
			t.Errorf("%s another owner's user = %d, want 404", action, rec.Code)
		}
	}
	for op, n := range map[string]int{"owner.user.disable": 1, "owner.user.enable": 1, "owner.user.remove": 1} {
		if len(calls[op]) != n {
			t.Errorf("%s called %d times, want %d: %v", op, len(calls[op]), n, calls[op])
		}
	}
	if want := fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"bob"}`, bob.ID); len(calls["owner.user.remove"]) == 1 && calls["owner.user.remove"][0] != want {
		t.Errorf("owner.user.remove args = %s, want %s", calls["owner.user.remove"][0], want)
	}
}

// A refusal from the agent, such as a closed admin window, leaves the users as they were.
func TestOwnerUserChangesNeedTheAgent(t *testing.T) {
	ctx := context.Background()
	h, admin, _ := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	for _, op := range []string{"owner.user.create", "owner.user.remove", "owner.user.disable"} {
		h.agent.on(op, func(*api.Actor, string, json.RawMessage) (any, error) {
			return nil, api.Errorf(api.CodeForbidden, "refused")
		})
	}
	admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"carol"}, "password": {"Correct-Horse-7Battery"}})
	admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/disable", bob.ID), url.Values{})
	admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/remove", bob.ID), url.Values{})
	if _, err := h.store.GetUserByName(ctx, "carol"); err == nil {
		t.Error("carol was added although the agent refused")
	}
	if got, err := h.store.GetUser(ctx, bob.ID); err != nil || got.Disabled {
		t.Errorf("bob = %+v, %v; want present and enabled", got, err)
	}
}
