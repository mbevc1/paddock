package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
)

func TestSessionEndIsAnAuditedAdminOperation(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme Ltd"}, &created); err != nil {
		t.Fatal(err)
	}
	owner := &api.Actor{UserID: 12, Role: api.RoleOwner, OwnerID: created.OwnerID}

	for _, tc := range []struct {
		name string
		args SessionEndArgs
		want []string
	}{
		{"owner user", SessionEndArgs{Role: "owner", OwnerID: created.OwnerID, UserID: 12, Username: "alice"},
			[]string{`"role":"owner"`, `"owner_id":`, `"user_id":12`, `"username":"alice"`}},
		{"admin", SessionEndArgs{Role: "admin", UserID: 1, Username: "admin"},
			[]string{`"role":"admin"`, `"user_id":1`, `"username":"admin"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := web.Call(ctx, "session.end", admin, "", tc.args, nil); err != nil {
				t.Fatal(err)
			}
			entries, err := e.store.ListAudit(ctx, 0, 0, 1)
			if err != nil || len(entries) != 1 || entries[0].Op != "session.end" || entries[0].Result != "ok" {
				t.Fatalf("audit = %+v, %v", entries, err)
			}
			for _, w := range tc.want {
				if !strings.Contains(entries[0].Args, w) {
					t.Errorf("audit args %s lack %s", entries[0].Args, w)
				}
			}
			wantCode(t, web.Call(ctx, "session.end", owner, "", tc.args, nil), api.CodeForbidden)
		})
	}

	for name, bad := range map[string]SessionEndArgs{
		"unknown owner":       {Role: "owner", OwnerID: created.OwnerID + 1, UserID: 12, Username: "alice"},
		"owner user no id":    {Role: "owner", OwnerID: created.OwnerID, Username: "alice"},
		"bad username":        {Role: "owner", OwnerID: created.OwnerID, UserID: 12, Username: "Alice\n"},
		"unknown admin":       {Role: "admin", UserID: 2, Username: "admin"},
		"admin wrong name":    {Role: "admin", UserID: 1, Username: "root"},
		"admin with owner id": {Role: "admin", OwnerID: created.OwnerID, UserID: 1, Username: "admin"},
		"no role":             {OwnerID: created.OwnerID, UserID: 12, Username: "alice"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := web.Call(ctx, "session.end", admin, "", bad, nil); err == nil {
				t.Error("accepted")
			}
		})
	}
}
