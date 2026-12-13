package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
)

// Owner users live in the panel's web.db, so the panel resets their MFA itself; it asks the
// agent first, so that only an admin past the admin gate can, and the audit log shows who did.
func TestOwnerMFAResetIsAnAuditedAdminOperation(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme Ltd"}, &created); err != nil {
		t.Fatal(err)
	}

	reset := OwnerMFAResetArgs{OwnerID: created.OwnerID, UserID: 12, Username: "alice"}
	if err := web.Call(ctx, "owner.mfa.reset", admin, "", reset, nil); err != nil {
		t.Fatal(err)
	}
	entries, err := e.store.ListAudit(ctx, 0, 0, 1)
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit = %v, %v", entries, err)
	}
	if en := entries[0]; en.Op != "owner.mfa.reset" || en.Result != "ok" || !strings.Contains(en.Args, `"username":"alice"`) || !strings.Contains(en.Args, `"user_id":12`) {
		t.Errorf("audit entry = %+v", en)
	}

	owner := &api.Actor{UserID: 12, Role: api.RoleOwner, OwnerID: created.OwnerID}
	wantCode(t, web.Call(ctx, "owner.mfa.reset", owner, "", reset, nil), api.CodeForbidden)
	for name, bad := range map[string]OwnerMFAResetArgs{
		"unknown owner": {OwnerID: created.OwnerID + 1, UserID: 12, Username: "alice"},
		"no user":       {OwnerID: created.OwnerID, Username: "alice"},
		"bad username":  {OwnerID: created.OwnerID, UserID: 12, Username: "Alice\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := web.Call(ctx, "owner.mfa.reset", admin, "", bad, nil); err == nil {
				t.Error("accepted")
			}
		})
	}
}
