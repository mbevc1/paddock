package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/web/store"
)

func ownerUsersHarness(t *testing.T, disabled bool) (*harness, *browser, map[string][]string) {
	t.Helper()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd", Disabled: disabled, Limits: ops.LimitsView{MaxCollaborators: 3}}, nil
	})
	calls := map[string][]string{}
	for _, op := range []string{"owner.user.create", "owner.user.remove", "owner.user.disable", "owner.user.enable", "owner.user.primary", "owner.user.invite"} {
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
	for _, want := range []string{user(bob, "disable"), user(bob, "remove"), user(alice, "disable")} {
		wantBody(t, page, `action="`+want+`"`)
	}
	wantBody(t, page, `<button type="submit" class="warn small">Disable</button>`,
		`<p class="muted">1 of 3 collaborators, the limit set under <a href="#limits">Limits</a>.</p>`, `<h2 id="limits">Limits</h2>`)

	wantRedirect(t, admin.do("POST", user(bob, "disable"), url.Values{}), "/admin/owners/3?flash=")
	if got, _ := h.store.GetUser(ctx, bob.ID); !got.UserDisabled || !got.Disabled {
		t.Errorf("bob after disable = %+v", got)
	}
	if got, _ := h.store.GetUser(ctx, alice.ID); got.Disabled {
		t.Error("disabling bob disabled alice")
	}
	wantRedirect(t, bobs.do("GET", "/dashboard", nil), "/login")
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(), `action="`+user(bob, "enable")+`"`,
		`<button type="submit" class="go small">Enable</button>`)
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

// The owner's primary user goes only with the owner: an admin hands the role to another user
// before removing them, and may still disable them.
func TestPrimaryUserIsProtected(t *testing.T) {
	ctx := context.Background()
	h, admin, calls := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	mallory := h.user("mallory", store.RoleOwner, 4)
	user := func(u store.User, action string) string {
		return fmt.Sprintf("/admin/owners/3/users/%d/%s", u.ID, action)
	}

	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	wantBody(t, page, `alice <span class="badge" title="Goes only with the owner">primary</span>`,
		`action="`+user(bob, "remove")+`"`, `action="`+user(bob, "primary")+`"`, `action="`+user(alice, "disable")+`"`)
	for _, unwanted := range []string{user(alice, "remove"), user(alice, "primary")} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the primary user is offered %s", unwanted)
		}
	}

	if rec := admin.do("POST", user(alice, "remove"), url.Values{}); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("removing the primary user: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.store.GetUser(ctx, alice.ID); err != nil {
		t.Fatal("the primary user was removed")
	}
	if len(calls["owner.user.remove"]) != 0 {
		t.Error("the agent was asked to remove the primary user")
	}

	wantRedirect(t, admin.do("POST", user(bob, "primary"), url.Values{}), "/admin/owners/3?flash=")
	if want := fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"bob"}`, bob.ID); len(calls["owner.user.primary"]) != 1 || calls["owner.user.primary"][0] != want {
		t.Errorf("owner.user.primary calls = %v, want %s", calls["owner.user.primary"], want)
	}
	if a, _ := h.store.GetUser(ctx, alice.ID); a.Primary {
		t.Error("alice is still primary after the handover")
	}
	if b, _ := h.store.GetUser(ctx, bob.ID); !b.Primary {
		t.Error("bob is not primary after the handover")
	}
	wantRedirect(t, admin.do("POST", user(alice, "remove"), url.Values{}), "/admin/owners/3?flash=")
	wantRedirect(t, admin.do("POST", user(bob, "disable"), url.Values{}), "/admin/owners/3?flash=")
	if b, _ := h.store.GetUser(ctx, bob.ID); !b.UserDisabled {
		t.Error("an admin could not disable the primary user")
	}
	if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/primary", mallory.ID), url.Values{}); rec.Code != http.StatusNotFound {
		t.Errorf("making another owner's user primary = %d, want 404", rec.Code)
	}

	h.agent.on("owner.user.primary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeForbidden, "refused")
	})
	carol := h.user("carol", store.RoleOwner, 3)
	admin.do("POST", user(carol, "primary"), url.Values{})
	if c, _ := h.store.GetUser(ctx, carol.ID); c.Primary {
		t.Error("carol became primary although the agent refused")
	}
}

// The header names the kind of account: admin, the owner's primary user, or another user of
// the owner.
func TestHeaderShowsTheKindOfUser(t *testing.T) {
	h, admin, _ := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	h.user("bob", store.RoleOwner, 3)
	for name, want := range map[string]string{
		"alice": `<a class="whoami" href="/security" aria-current="page">alice <span class="badge" title="The owner's primary user">owner</span></a>`,
		"bob":   `<a class="whoami" href="/security" aria-current="page">bob <span class="badge" title="Reaches only the sites granted to them">collaborator</span></a>`,
	} {
		b := h.browser()
		wantRedirect(t, b.login(name, ownerPassword), "/")
		wantBody(t, b.do("GET", "/security", nil).Body.String(), want)
	}
	wantBody(t, admin.do("GET", "/admin/owners", nil).Body.String(), `<span class="badge">admin</span></a>`)
}

// Every change to an owner's users tells the agent who the owner's users are, which is how it
// tells the primary user from collaborators.
func TestOwnerUserChangesSyncTheAgent(t *testing.T) {
	h, admin, _ := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	var last string
	h.agent.on("owner.users.sync", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		last = string(raw)
		return nil, nil
	})
	sync := func(users string) string {
		return fmt.Sprintf(`{"owners":[{"owner_id":3,"primary_user_id":%d,"users":[%s]}]}`, alice.ID, users)
	}

	wantRedirect(t, admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"bob"}, "password": {"Correct-Horse-7Battery"}}), "/admin/owners/3?flash=")
	bob, err := h.store.GetUserByName(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	if want := sync(fmt.Sprintf(`{"id":%d},{"id":%d}`, alice.ID, bob.ID)); last != want {
		t.Errorf("after adding bob the agent got %s, want %s", last, want)
	}
	wantRedirect(t, admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/disable", bob.ID), url.Values{}), "/admin/owners/3?flash=")
	if want := sync(fmt.Sprintf(`{"id":%d},{"id":%d,"disabled":true}`, alice.ID, bob.ID)); last != want {
		t.Errorf("after disabling bob the agent got %s, want %s", last, want)
	}
	wantRedirect(t, admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/remove", bob.ID), url.Values{}), "/admin/owners/3?flash=")
	if want := sync(fmt.Sprintf(`{"id":%d}`, alice.ID)); last != want {
		t.Errorf("after removing bob the agent got %s, want %s", last, want)
	}

	h.agent.on("owner.users.sync", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "agent restarting")
	})
	rec := admin.do("POST", "/admin/owners/3/users", url.Values{"username": {"carol"}, "password": {"Correct-Horse-8Battery"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=Added+carol.") {
		t.Errorf("a failed sync after adding carol: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.store.GetUserByName(context.Background(), "carol"); err != nil {
		t.Error("carol was not added although only the sync failed")
	}
}

func TestPanelStartSyncsEveryOwner(t *testing.T) {
	h, _, _ := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	carol := h.user("carol", store.RoleOwner, 5)
	h.user("root2", store.RoleAdmin, 0)
	var got string
	h.agent.on("owner.users.sync", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		got = string(raw)
		return nil, nil
	})
	h.srv.SyncAllOwnerUsers(context.Background(), time.Millisecond)
	want := fmt.Sprintf(`{"owners":[{"owner_id":3,"primary_user_id":%d,"users":[{"id":%d},{"id":%d}]},{"owner_id":5,"primary_user_id":%d,"users":[{"id":%d}]}]}`,
		alice.ID, alice.ID, bob.ID, carol.ID, carol.ID)
	if got != want {
		t.Errorf("startup sync = %s, want %s", got, want)
	}
}

func TestAdminGrantsSitesToACollaborator(t *testing.T) {
	h, admin, _ := ownerUsersHarness(t, false)
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00001", OwnerID: 3, Primary: "a.example.com"}, {ID: "v00002", OwnerID: 3, Primary: "b.example.com"}}, nil
	})
	h.agent.on("owner.grants", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.UserGrants{{UserID: bob.ID, VhostIDs: []string{"v00002"}}}, nil
	})
	var set string
	h.agent.on("owner.user.grants.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		set = string(raw)
		return nil, nil
	})

	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	wantBody(t, page, fmt.Sprintf(`action="/admin/owners/3/users/%d/sites"`, bob.ID),
		`<summary>Sites: 1 of 2</summary>`,
		`<input type="checkbox" data-check-all="vhost" aria-label="Select all sites" hidden>`,
		fmt.Sprintf(`<input type="checkbox" name="vhost" value="v00001" id="site-%d-v00001"></td><td><label for="site-%d-v00001">a.<wbr>example.<wbr>com</label>`, bob.ID, bob.ID),
		fmt.Sprintf(`<input type="checkbox" name="vhost" value="v00002" id="site-%d-v00002" checked></td>`, bob.ID),
		`bob <span class="badge" title="Reaches only the sites granted below">collaborator</span>`)
	if strings.Contains(page, fmt.Sprintf(`/users/%d/sites`, alice.ID)) {
		t.Error("the primary user is offered a sites form")
	}

	wantRedirect(t, admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/sites", bob.ID), url.Values{"vhost": {"v00001", "v00002"}}), "/admin/owners/3?flash=")
	if want := fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"bob","vhost_ids":["v00001","v00002"]}`, bob.ID); set != want {
		t.Errorf("grants sent = %s, want %s", set, want)
	}
	wantRedirect(t, admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/sites", bob.ID), url.Values{}), "/admin/owners/3?flash=")
	if want := fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"bob","vhost_ids":[]}`, bob.ID); set != want {
		t.Errorf("grants sent with nothing ticked = %s, want %s", set, want)
	}
	if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/sites", alice.ID), url.Values{"vhost": {"v00001"}}); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("sites for the primary user: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// Collaborators start with no sites, so the first grant needs the sites form while no
// collaborator of the owner has any.
func TestSitesFormWhenNoCollaboratorHasSites(t *testing.T) {
	h, admin, _ := ownerUsersHarness(t, false)
	h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00001", OwnerID: 3, Primary: "a.example.com"}}, nil
	})
	h.agent.on("owner.grants", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.UserGrants{}, nil })
	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	wantBody(t, page, fmt.Sprintf(`action="/admin/owners/3/users/%d/sites"`, bob.ID), `<summary>Sites: 0 of 1</summary>`,
		fmt.Sprintf(`<input type="checkbox" name="vhost" value="v00001" id="site-%d-v00001"></td>`, bob.ID))

	h.agent.on("owner.grants", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "internal error")
	})
	page = admin.do("GET", "/admin/owners/3", nil).Body.String()
	if strings.Contains(page, `/sites"`) {
		t.Error("the sites form shows grants that could not be read")
	}
	wantBody(t, page, `Collaborators' sites could not be read`)
}
