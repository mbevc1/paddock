package web

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

// An owner created with MFA required, or one an admin later requires it of, signs in to the
// Security page and goes nowhere else until an authenticator is set up.
func TestRequiredMFAIsSetUpAtFirstSignIn(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerCreated{OwnerID: 7}, nil
	})
	wantBody(t, admin.do("GET", "/admin/owners", nil).Body.String(),
		`<label class="check"><input type="checkbox" name="require_mfa"> Require MFA (set up at first sign-in)</label>`)
	admin.do("POST", "/admin/owners", url.Values{"name": {"Carol Co"}, "username": {"carol"}, "password": {"Correct-Horse-7Battery"}, "require_mfa": {"on"}})
	admin.do("POST", "/admin/owners", url.Values{"name": {"Dave Co"}, "username": {"dave"}, "password": {"Correct-Horse-8Battery"}})
	carol, err := h.store.GetUserByName(ctx, "carol")
	if err != nil || !carol.TOTPRequired {
		t.Fatalf("carol = %+v, %v", carol, err)
	}
	if dave, err := h.store.GetUserByName(ctx, "dave"); err != nil || dave.TOTPRequired {
		t.Errorf("dave = %+v, %v", dave, err)
	}

	b := h.browser()
	wantRedirect(t, b.login("carol", "Correct-Horse-7Battery"), "/")
	wantRedirect(t, b.do("GET", "/dashboard", nil), "/security")
	wantBody(t, b.do("GET", "/security", nil).Body.String(), "Your account requires MFA. Set up an authenticator to continue.")

	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPSecret(ctx, carol.ID, secret); err != nil {
		t.Fatal(err)
	}
	b = h.browser()
	wantRedirect(t, b.login("carol", "Correct-Horse-7Battery"), "/login/totp")
	wantRedirect(t, b.do("POST", "/login/totp", url.Values{"code": {auth.TOTPCode(secret, auth.TOTPStep(h.now))}}), "/dashboard")

	// An existing user whose owner an admin later requires MFA of is held the same way.
	dave, _ := h.store.GetUserByName(ctx, "dave")
	if err := h.store.SetTOTPRequired(ctx, dave.ID, true); err != nil {
		t.Fatal(err)
	}
	d := h.browser()
	d.login("dave", "Correct-Horse-8Battery")
	wantRedirect(t, d.do("GET", "/dashboard", nil), "/security")
}
