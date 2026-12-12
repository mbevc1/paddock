package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/web/store"
)

// An owner's users live in web.db, so the agent never sees changes to them: the panel itself
// holds them to the admin window, as the agent holds changes to an owner's sites.
func TestOwnerUserChangesNeedTheAdminWindow(t *testing.T) {
	ctx := context.Background()
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	user := fmt.Sprintf("/admin/owners/3/users/%d", alice.ID)
	for path, form := range map[string]url.Values{
		"/admin/owners/3/totp": {},
		user + "/username":     {"username": {"mallory"}},
		user + "/password":     {"password": {"Correct-Horse-7Battery"}},
	} {
		wantBody(t, b.do("POST", path, form).Body.String(), "Confirm admin access")
	}
	got, err := h.store.GetUser(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.TOTPRequired || got.Username != "alice" {
		t.Errorf("alice changed with the window closed: %+v", got)
	}
	if ok, _, _ := auth.VerifyPassword(ownerPassword, got.PasswordHash); !ok {
		t.Error("alice's password changed with the window closed")
	}

	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.OwnerView{}, nil })
	wantRedirect(t, b.do("POST", "/admin/owners/3/totp", url.Values{}), "/admin/owners/3?flash=")
	if got, _ := h.store.GetUser(ctx, alice.ID); got.TOTPRequired {
		t.Error("MFA is still required after the change with the window open")
	}
}
