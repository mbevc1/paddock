package web

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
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
	wantBody(t, b.do("GET", "/admin/owners/3", nil).Body.String(), off)
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	wantBody(t, b.do("GET", "/admin/owners/3", nil).Body.String(), on)
}
