package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func TestPrimaryUserManagesCollaborators(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme Ltd"}, &created); err != nil {
		t.Fatal(err)
	}
	id := created.OwnerID
	if err := e.store.SyncOwnerUsers(ctx, id, 10, []state.OwnerUser{{ID: 10}, {ID: 11}}); err != nil {
		t.Fatal(err)
	}
	primary := &api.Actor{UserID: 10, Role: api.RoleOwner, OwnerID: id}
	collab := &api.Actor{UserID: 11, Role: api.RoleOwner, OwnerID: id}
	// The admin's own user ID never is an owner user's, so give it the primary user's to test
	// that acting as an owner alone is refused.
	impersonating := &api.Actor{UserID: 10, Role: api.RoleOwner, OwnerID: id, ImpersonatedBy: 1}
	bob := OwnUserArgs{UserID: 11, Username: "bob", By: "alice"}

	for _, tc := range []struct {
		op   string
		args any
		msg  string
	}{
		{"owner.users.invite", OwnInviteArgs{Username: "carol", By: "alice"}, "alice invited carol"},
		{"owner.users.renew", bob, "alice made a new invitation link for bob"},
		{"owner.users.disable", bob, "alice disabled bob"},
		{"owner.users.enable", bob, "alice enabled bob"},
		{"owner.users.remove", bob, "alice removed bob"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			if err := web.Call(ctx, tc.op, primary, "", tc.args, nil); err != nil {
				t.Fatal(err)
			}
			events, err := e.store.ListEvents(ctx, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			last := events[len(events)-1]
			if last.Kind != state.EventOwnerUsers || last.OwnerID != id || last.Message != tc.msg {
				t.Errorf("event = %+v, want %q for the owner's users", last, tc.msg)
			}
			entries, err := e.store.ListAudit(ctx, 0, 0, 1)
			if err != nil || len(entries) != 1 || entries[0].Op != tc.op {
				t.Errorf("audit = %+v, %v", entries, err)
			}
			for _, who := range []*api.Actor{collab, impersonating, admin} {
				if err := web.Call(ctx, tc.op, who, "", tc.args, nil); err == nil {
					t.Errorf("%+v ran %s", who, tc.op)
				}
			}
		})
	}

	// Only the owner's own collaborators, not its primary user or a stranger.
	for _, target := range []OwnUserArgs{{UserID: 10, Username: "alice", By: "alice"}, {UserID: 99, Username: "zed", By: "alice"}} {
		wantCode(t, web.Call(ctx, "owner.users.remove", primary, "", target, nil), api.CodeNotFound)
	}
	wantCode(t, web.Call(ctx, "owner.users.invite", primary, "", OwnInviteArgs{Username: "Bad Name", By: "alice"}, nil), api.CodeInvalidArgument)

	// The collaborator limit holds for owners as for admins.
	l, _ := e.store.GetLimits(ctx, id)
	l.MaxCollaborators = 1
	if err := e.store.SetLimits(ctx, id, l); err != nil {
		t.Fatal(err)
	}
	err := web.Call(ctx, "owner.users.invite", primary, "", OwnInviteArgs{Username: "dave", By: "alice"}, nil)
	wantCode(t, err, api.CodeLimitExceeded)
	if err == nil || !strings.Contains(err.Error(), "collaborator limit reached (1)") {
		t.Errorf("over the limit = %v", err)
	}

	// A disabled primary user manages nothing.
	if err := e.store.SyncOwnerUsers(ctx, id, 10, []state.OwnerUser{{ID: 10, Disabled: true}, {ID: 11}}); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "owner.users.disable", primary, "", bob, nil); err == nil {
		t.Error("a disabled primary user disabled a collaborator")
	}
}
