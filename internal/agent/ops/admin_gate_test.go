package ops

import (
	"context"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

// An admin who is not acting as an owner reads any owner's resources as a known, enabled admin,
// and changes them only through the admin gate: an open window, or a code that opens one.
func TestAdminOnOwnerOperations(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	var enrolled TOTPEnrollment
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 1, Username: "admin"}, &enrolled); err != nil {
		t.Fatal(err)
	}
	secret := secretFromURI(t, enrolled.TOTPURI)
	admin := &api.Actor{UserID: 1, Role: api.RoleAdmin}
	read := func(actor *api.Actor) error {
		return web.Call(ctx, "vhost.get", actor, "", VhostIDArgs{VhostID: "v00001"}, &VhostView{})
	}
	change := func(actor *api.Actor, code, suffix string) error {
		return web.Call(ctx, "db.create", actor, code, DBArgs{VhostID: "v00001", Suffix: suffix}, nil)
	}

	if err := read(admin); err != nil {
		t.Errorf("an admin reading with the window closed: %v", err)
	}
	wantCode(t, change(admin, "", "one"), api.CodeTOTPRequired)

	if err := change(admin, auth.TOTPCode(secret, auth.TOTPStep(e.now)), "one"); err != nil {
		t.Errorf("an admin changing with a code: %v", err)
	}
	if err := change(admin, "", "two"); err != nil {
		t.Errorf("an admin changing with the window open: %v", err)
	}
	e.now = e.now.Add(agent.AdminWindow + time.Minute)
	wantCode(t, change(admin, "", "three"), api.CodeTOTPRequired)
	wantCode(t, change(admin, "000000", "three"), api.CodeTOTPInvalid)

	stranger := &api.Actor{UserID: 999, Role: api.RoleAdmin}
	wantCode(t, read(stranger), api.CodeForbidden)
	wantCode(t, change(stranger, "", "four"), api.CodeForbidden)
}
