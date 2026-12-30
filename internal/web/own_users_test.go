package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/web/store"
)

// ownUsersHarness signs in alice, owner 3's primary user, and records the owner.users calls.
func ownUsersHarness(t *testing.T) (*harness, *browser, map[string][]string) {
	t.Helper()
	h, alice := vhostBrowser(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd", Limits: ops.LimitsView{MaxCollaborators: 3}}, nil
	})
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00001", OwnerID: 3, Primary: "a.example.com"}, {ID: "v00002", OwnerID: 3, Primary: "b.example.com"}}, nil
	})
	h.agent.on("owner.users.grants", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.UserGrants{}, nil })
	calls := map[string][]string{}
	for _, op := range []string{"owner.users.invite", "owner.users.renew", "owner.users.disable", "owner.users.enable", "owner.users.remove", "owner.users.sites", "owner.users.sync"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			calls[op] = append(calls[op], string(raw))
			return nil, nil
		})
	}
	return h, alice, calls
}

func TestPrimaryUserInvitesAndManagesCollaborators(t *testing.T) {
	ctx := context.Background()
	h, alice, calls := ownUsersHarness(t)
	wantBody(t, alice.do("GET", "/dashboard", nil).Body.String(), `<a href="/team">Team</a>`)
	page := alice.do("GET", "/team", nil).Body.String()
	wantBody(t, page, "<h1>Team</h1>", "0 of 3 collaborators", `<form method="post" action="/team" class="inline">`)

	aliceUser, _ := h.store.GetUserByName(ctx, "alice")
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPSecret(ctx, aliceUser.ID, secret); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPRequired(ctx, aliceUser.ID, true); err != nil {
		t.Fatal(err)
	}
	rec := alice.do("POST", "/team", url.Values{"username": {"bob"}})
	m := inviteLink.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || m == nil {
		t.Fatalf("invite bob = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if want := `{"username":"bob","by":"alice"}`; len(calls["owner.users.invite"]) != 1 || calls["owner.users.invite"][0] != want {
		t.Errorf("owner.users.invite calls = %v", calls["owner.users.invite"])
	}
	bob, err := h.store.GetUserByName(ctx, "bob")
	if err != nil || bob.OwnerID != 3 || bob.Primary || bob.Role != store.RoleOwner || !bob.TOTPRequired {
		t.Fatalf("bob = %+v, %v", bob, err)
	}
	if len(calls["owner.users.sync"]) == 0 {
		t.Error("the agent was not told of bob")
	}
	if rec := h.browser().do("GET", "/invite?token="+m[1], nil); rec.Code != http.StatusOK {
		t.Errorf("bob's link = %d", rec.Code)
	}
	user := func(action string) string { return fmt.Sprintf("/team/%d/%s", bob.ID, action) }
	wantBody(t, alice.do("GET", "/team", nil).Body.String(), "1 of 3 collaborators", ">invited</span>",
		`action="`+user("invite")+`"`, `action="`+user("disable")+`"`, `action="`+user("remove")+`"`)

	rec = alice.do("POST", user("invite"), url.Values{})
	if m2 := inviteLink.FindStringSubmatch(rec.Body.String()); rec.Code != http.StatusOK || m2 == nil || m2[1] == m[1] {
		t.Errorf("new link = %d", rec.Code)
	}
	wantRedirect(t, alice.do("POST", user("disable"), url.Values{}), "/team?flash=")
	if got, _ := h.store.GetUser(ctx, bob.ID); !got.UserDisabled {
		t.Error("bob is not disabled")
	}
	wantRedirect(t, alice.do("POST", user("enable"), url.Values{}), "/team?flash=")
	if got, _ := h.store.GetUser(ctx, bob.ID); got.UserDisabled {
		t.Error("bob is still disabled")
	}
	wantRedirect(t, alice.do("POST", user("remove"), url.Values{}), "/team?flash=")
	if _, err := h.store.GetUser(ctx, bob.ID); err == nil {
		t.Error("bob was not removed")
	}
	want := fmt.Sprintf(`{"user_id":%d,"username":"bob","by":"alice"}`, bob.ID)
	for _, op := range []string{"owner.users.renew", "owner.users.disable", "owner.users.enable", "owner.users.remove"} {
		if len(calls[op]) != 1 || calls[op][0] != want {
			t.Errorf("%s calls = %v, want %s", op, calls[op], want)
		}
	}

	// alice herself and another owner's user are not hers to manage.
	mallory := h.user("mallory", store.RoleOwner, 4)
	for _, u := range []store.User{aliceUser, mallory} {
		if rec := alice.do("POST", fmt.Sprintf("/team/%d/disable", u.ID), url.Values{}); rec.Code != http.StatusNotFound {
			t.Errorf("disabling %s = %d, want 404", u.Username, rec.Code)
		}
	}

	// The agent's refusal, such as the collaborator limit, reaches the page.
	h.agent.on("owner.users.invite", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeLimitExceeded, "collaborator limit reached (3)")
	})
	rec = alice.do("POST", "/team", url.Values{"username": {"carol"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=") {
		t.Errorf("over the limit = %d %s", rec.Code, loc)
	}
	if _, err := h.store.GetUserByName(ctx, "carol"); err == nil {
		t.Error("carol was created although the agent refused")
	}
}

func TestPrimaryUserChoosesACollaboratorsSites(t *testing.T) {
	ctx := context.Background()
	h, alice, calls := ownUsersHarness(t)
	aliceUser, _ := h.store.GetUserByName(ctx, "alice")
	bob := h.user("bob", store.RoleOwner, 3)
	sites := fmt.Sprintf("/team/%d/sites", bob.ID)

	// The form shows while no collaborator has a site, or the first could never be granted.
	page := alice.do("GET", "/team", nil).Body.String()
	wantBody(t, page, `action="`+sites+`"`, "<summary>Sites: 0 of 2</summary>")
	if strings.Contains(page, fmt.Sprintf("/team/%d/sites", aliceUser.ID)) {
		t.Error("the primary user is offered a sites form")
	}
	h.agent.on("owner.users.grants", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.UserGrants{{UserID: bob.ID, VhostIDs: []string{"v00002"}}}, nil
	})
	wantBody(t, alice.do("GET", "/team", nil).Body.String(), "<summary>Sites: 1 of 2</summary>",
		fmt.Sprintf(`value="v00001" id="site-%d-v00001"></td>`, bob.ID), fmt.Sprintf(`value="v00002" id="site-%d-v00002" checked></td>`, bob.ID))

	wantRedirect(t, alice.do("POST", sites, url.Values{"vhost": {"v00001", "v00002"}}), "/team?flash=")
	wantRedirect(t, alice.do("POST", sites, url.Values{}), "/team?flash=")
	want := []string{
		fmt.Sprintf(`{"user_id":%d,"username":"bob","by":"alice","vhost_ids":["v00001","v00002"]}`, bob.ID),
		fmt.Sprintf(`{"user_id":%d,"username":"bob","by":"alice","vhost_ids":[]}`, bob.ID),
	}
	if !slices.Equal(calls["owner.users.sites"], want) {
		t.Errorf("owner.users.sites calls = %v, want %v", calls["owner.users.sites"], want)
	}

	mallory := h.user("mallory", store.RoleOwner, 4)
	for _, u := range []store.User{aliceUser, mallory} {
		if rec := alice.do("POST", fmt.Sprintf("/team/%d/sites", u.ID), url.Values{"vhost": {"v00001"}}); rec.Code != http.StatusNotFound {
			t.Errorf("sites for %s = %d, want 404", u.Username, rec.Code)
		}
	}
	h.now = h.now.Add(stepUpWindow + time.Minute)
	alice.do("POST", sites, url.Values{"vhost": {"v00001"}})
	if n := len(calls["owner.users.sites"]); n != len(want) {
		t.Errorf("%d calls after a refused and an unconfirmed change, want %d", n, len(want))
	}

	h.agent.on("owner.users.grants", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "internal error")
	})
	page = alice.do("GET", "/team", nil).Body.String()
	if strings.Contains(page, sites) {
		t.Error("the sites form shows grants that could not be read")
	}
	wantBody(t, page, "Collaborators' sites could not be read")
}

func TestOnlyThePrimaryUserSeesTheUsersPage(t *testing.T) {
	_, _, bob, bobUser := collaboratorBrowsers(t)
	if rec := bob.do("GET", "/team", nil); rec.Code != http.StatusNotFound {
		t.Errorf("a collaborator's /team = %d, want 404", rec.Code)
	}
	if rec := bob.do("POST", fmt.Sprintf("/team/%d/sites", bobUser.ID), url.Values{"vhost": {"v00001"}}); rec.Code != http.StatusNotFound {
		t.Errorf("a collaborator granting themselves sites = %d, want 404", rec.Code)
	}
	if body := bob.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/team"`) {
		t.Error("a collaborator is offered the Users page")
	}
	_, admin := adminOverviewHarness(t)
	if rec := admin.do("GET", "/team", nil); rec.Code != http.StatusNotFound {
		t.Errorf("an admin's /team = %d, want 404", rec.Code)
	}
}
