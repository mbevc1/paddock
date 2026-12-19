package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
)

// Owner users live in the panel's web.db, so the panel changes them itself; it asks the agent
// first, so that only an admin past the admin gate can, and the audit log shows who did what.
func TestOwnerUserChangesAreAuditedAdminOperations(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme Ltd"}, &created); err != nil {
		t.Fatal(err)
	}
	alice := OwnerUserArgs{OwnerID: created.OwnerID, UserID: 12, Username: "alice"}
	owner := &api.Actor{UserID: 12, Role: api.RoleOwner, OwnerID: created.OwnerID}

	for _, tc := range []struct {
		op   string
		args any
		want []string
	}{
		{"owner.user.mfa.reset", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.rename", OwnerUserRenameArgs{OwnerUserArgs: alice, NewUsername: "alice.smith"}, []string{`"user_id":12`, `"username":"alice"`, `"new_username":"alice.smith"`}},
		{"owner.user.password.reset", OwnerUserPasswordArgs{OwnerUserArgs: alice, Generated: true, MustChange: true}, []string{`"user_id":12`, `"generated":true`, `"must_change":true`}},
		{"owner.mfa.require", OwnerMFARequireArgs{OwnerID: created.OwnerID, Required: true}, []string{`"required":true`}},
		{"owner.user.create", OwnerUserCreateArgs{OwnerID: created.OwnerID, Username: "bob", Generated: true, MustChange: true}, []string{`"username":"bob"`, `"generated":true`, `"must_change":true`}},
		{"owner.user.remove", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.disable", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.enable", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.primary", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.invite", alice, []string{`"user_id":12`, `"username":"alice"`}},
		{"owner.user.create", OwnerUserCreateArgs{OwnerID: created.OwnerID, Username: "carol", Invited: true}, []string{`"username":"carol"`, `"invited":true`}},
	} {
		t.Run(tc.op, func(t *testing.T) {
			if err := web.Call(ctx, tc.op, admin, "", tc.args, nil); err != nil {
				t.Fatal(err)
			}
			entries, err := e.store.ListAudit(ctx, 0, 0, 1)
			if err != nil || len(entries) != 1 {
				t.Fatalf("audit = %v, %v", entries, err)
			}
			en := entries[0]
			if en.Op != tc.op || en.Result != "ok" {
				t.Errorf("audit entry = %+v", en)
			}
			for _, w := range append(tc.want, `"owner_id":`) {
				if !strings.Contains(en.Args, w) {
					t.Errorf("audit args %s lack %s", en.Args, w)
				}
			}
			wantCode(t, web.Call(ctx, tc.op, owner, "", tc.args, nil), api.CodeForbidden)
		})
	}

	for name, bad := range map[string]struct {
		op   string
		args any
	}{
		"unknown owner":    {"owner.user.mfa.reset", OwnerUserArgs{OwnerID: created.OwnerID + 1, UserID: 12, Username: "alice"}},
		"no user":          {"owner.user.mfa.reset", OwnerUserArgs{OwnerID: created.OwnerID, Username: "alice"}},
		"bad username":     {"owner.user.mfa.reset", OwnerUserArgs{OwnerID: created.OwnerID, UserID: 12, Username: "Alice\n"}},
		"bad new username": {"owner.user.rename", OwnerUserRenameArgs{OwnerUserArgs: alice, NewUsername: "Not Valid"}},
		"same username":    {"owner.user.rename", OwnerUserRenameArgs{OwnerUserArgs: alice, NewUsername: "alice"}},
		"unknown owner 2":  {"owner.mfa.require", OwnerMFARequireArgs{OwnerID: created.OwnerID + 1}},
		"password in args": {"owner.user.password.reset", map[string]any{"owner_id": created.OwnerID, "user_id": 12, "username": "alice", "password": "x"}},
		"create password":  {"owner.user.create", map[string]any{"owner_id": created.OwnerID, "username": "bob", "password": "x"}},
		"create bad name":  {"owner.user.create", OwnerUserCreateArgs{OwnerID: created.OwnerID, Username: "Bob"}},
		"create no owner":  {"owner.user.create", OwnerUserCreateArgs{OwnerID: created.OwnerID + 1, Username: "bob"}},
		"remove no user":   {"owner.user.remove", OwnerUserArgs{OwnerID: created.OwnerID, Username: "alice"}},
		"disable no owner": {"owner.user.disable", OwnerUserArgs{OwnerID: created.OwnerID + 1, UserID: 12, Username: "alice"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := web.Call(ctx, bad.op, admin, "", bad.args, nil); err == nil {
				t.Error("accepted")
			}
		})
	}
}
