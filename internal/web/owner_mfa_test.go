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

func TestRequireMFABoxShowsTheOwnersSetting(t *testing.T) {
	ctx := context.Background()
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	off := `<label class="check"><input type="checkbox" name="required"> Require MFA</label>`
	on := `<label class="check"><input type="checkbox" name="required" checked> Require MFA</label>`
	page := b.do("GET", "/admin/owners/3", nil).Body.String()
	wantBody(t, page, off, `<div class="owner-wide"><form method="post" action="/admin/owners/3/totp" class="inline">`,
		"Applies to every user of this owner")
	if add, mfa := strings.Index(page, `action="/admin/owners/3/users"`), strings.Index(page, `action="/admin/owners/3/totp"`); add < 0 || mfa < add {
		t.Error("Require MFA is not below Add user")
	}
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	wantBody(t, b.do("GET", "/admin/owners/3", nil).Body.String(), on)
}

// An owner user who has lost both their authenticator and their recovery codes cannot remove
// MFA themselves, so an admin resets it, behind the admin gate and in the agent's audit log.
func TestAdminResetsAnOwnerUsersMFA(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 3)
	mallory := h.user("mallory", store.RoleOwner, 4)
	alices := h.browser()
	wantRedirect(t, alices.login("alice", ownerPassword), "/")
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []store.User{alice, mallory} {
		if err := h.store.SetTOTPSecret(ctx, u.ID, secret); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.store.ReplaceRecoveryCodes(ctx, alice.ID, []string{"x", "y"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	resetPath := func(u store.User) string { return fmt.Sprintf("/admin/owners/3/users/%d/mfa/reset", u.ID) }

	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	wantBody(t, page, `action="`+resetPath(alice)+`"`)
	if strings.Contains(page, resetPath(bob)) {
		t.Error("bob has no MFA to reset but is offered a reset")
	}

	var calls []ops.OwnerUserArgs
	gate := api.Errorf(api.CodeTOTPRequired, "admin code required")
	h.agent.on("owner.user.mfa.reset", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		if gate != nil {
			return nil, gate
		}
		var a ops.OwnerUserArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		calls = append(calls, a)
		return nil, nil
	})
	wantRedirect(t, admin.do("POST", resetPath(alice), url.Values{}), "/admin/owners/3?error=Enter+a+current+code")
	if got, _ := h.store.GetUser(ctx, alice.ID); got.TOTPSecret == nil {
		t.Fatal("alice's MFA was reset with the admin window closed")
	}

	gate = nil
	wantRedirect(t, admin.do("POST", resetPath(alice), url.Values{}), "/admin/owners/3?flash=")
	if want := (ops.OwnerUserArgs{OwnerID: 3, UserID: alice.ID, Username: "alice"}); len(calls) != 1 || calls[0] != want {
		t.Errorf("agent calls = %+v, want %+v", calls, want)
	}
	got, err := h.store.GetUser(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.TOTPSecret != nil || !got.TOTPRequired {
		t.Errorf("after the reset alice = secret %v, required %v; want no secret, still required", got.TOTPSecret != nil, got.TOTPRequired)
	}
	if n, _ := h.store.RecoveryCodesLeft(ctx, alice.ID); n != 0 {
		t.Errorf("alice keeps %d recovery codes", n)
	}
	wantRedirect(t, alices.do("GET", "/dashboard", nil), "/login")

	if rec := admin.do("POST", resetPath(bob), url.Values{}); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("reset of bob, who has no MFA: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := admin.do("POST", resetPath(mallory), url.Values{}); rec.Code != http.StatusNotFound {
		t.Errorf("reset of another owner's user = %d, want 404", rec.Code)
	}
	if len(calls) != 1 {
		t.Errorf("the agent was asked %d times, want once", len(calls))
	}
}

// Renaming an owner user, resetting their password and switching their owner's MFA
// requirement change only web.db, so each asks the agent first: the agent audits it, and a
// refusal leaves the user as they were.
func TestOwnerUserChangesReachTheAuditLog(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	user := fmt.Sprintf("/admin/owners/3/users/%d", alice.ID)
	ops3 := []string{"owner.user.rename", "owner.user.password.reset", "owner.mfa.require"}
	got := map[string]string{}
	var refuse error = api.Errorf(api.CodeForbidden, "refused")
	for _, op := range ops3 {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			got[op] = string(raw)
			return nil, refuse
		})
	}
	post := func() {
		admin.do("POST", user+"/username", url.Values{"username": {"alice.smith"}})
		admin.do("POST", user+"/password", url.Values{"password": {"Correct-Horse-7Battery"}, "request_reset": {"on"}})
		admin.do("POST", "/admin/owners/3/totp", url.Values{"required": {"on"}})
	}

	post()
	u, err := h.store.GetUser(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" || u.TOTPRequired || u.MustChangePassword {
		t.Errorf("alice changed although the agent refused: %+v", u)
	}
	if ok, _, _ := auth.VerifyPassword(ownerPassword, u.PasswordHash); !ok {
		t.Error("alice's password changed although the agent refused")
	}

	refuse = nil
	post()
	want := map[string]string{
		"owner.user.rename":         fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"alice","new_username":"alice.smith"}`, alice.ID),
		"owner.user.password.reset": fmt.Sprintf(`{"owner_id":3,"user_id":%d,"username":"alice.smith","generated":false,"must_change":true}`, alice.ID),
		"owner.mfa.require":         `{"owner_id":3,"required":true}`,
	}
	for op, w := range want {
		if got[op] != w {
			t.Errorf("%s args = %s, want %s", op, got[op], w)
		}
		if strings.Contains(got[op], "Correct-Horse") {
			t.Errorf("%s args carry the password: %s", op, got[op])
		}
	}
	if u, _ = h.store.GetUser(ctx, alice.ID); u.Username != "alice.smith" || !u.TOTPRequired || !u.MustChangePassword {
		t.Errorf("alice after the accepted changes = %+v", u)
	}
}
