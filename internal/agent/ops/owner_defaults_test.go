package ops

import (
	"context"
	"reflect"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func TestOwnerDefaults(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)

	var got LimitsView
	if err := web.Call(ctx, "owner.defaults.get", admin, "", struct{}{}, &got); err != nil {
		t.Fatal(err)
	}
	if want := limitsView(state.DefaultLimits()); !reflect.DeepEqual(got, want) {
		t.Errorf("defaults before any change = %+v, want %+v", got, want)
	}

	if err := web.Call(ctx, "owner.defaults.set", admin, "", LimitsArgs{MaxVhosts: ptr(3), DiskMB: ptr(5120)}, &got); err != nil {
		t.Fatal(err)
	}
	if got.MaxVhosts != 3 || got.DiskMB != 5120 || got.MaxDatabases != state.DefaultLimits().MaxDatabases {
		t.Errorf("after setting two defaults = %+v", got)
	}
	wantCode(t, web.Call(ctx, "owner.defaults.set", admin, "", LimitsArgs{MemoryMaxMB: ptr(0)}, nil), api.CodeInvalidArgument)

	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme"}, &created); err != nil {
		t.Fatal(err)
	}
	if l, err := e.store.GetLimits(ctx, created.OwnerID); err != nil || l.MaxVhosts != 3 || l.DiskMB != 5120 {
		t.Errorf("a new owner's limits = %+v, %v; want the saved defaults", l, err)
	}
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Beta", Limits: LimitsArgs{MaxVhosts: ptr(7)}}, &created); err != nil {
		t.Fatal(err)
	}
	if l, err := e.store.GetLimits(ctx, created.OwnerID); err != nil || l.MaxVhosts != 7 || l.DiskMB != 5120 {
		t.Errorf("a new owner with a limit given = %+v, %v", l, err)
	}

	owner := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: created.OwnerID}
	wantCode(t, web.Call(ctx, "owner.defaults.get", owner, "", struct{}{}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "owner.defaults.set", owner, "", LimitsArgs{MaxVhosts: ptr(9)}, nil), api.CodeForbidden)

	root := e.client(0)
	if err := root.Call(ctx, "owner.defaults.set", nil, "", LimitsArgs{MaxCronJobs: ptr(2)}, &got); err != nil || got.MaxCronJobs != 2 || got.MaxVhosts != 3 {
		t.Errorf("root setting a default = %+v, %v", got, err)
	}
	if err := root.Call(ctx, "owner.defaults.get", nil, "", struct{}{}, &got); err != nil || got.MaxCronJobs != 2 {
		t.Errorf("root reading the defaults = %+v, %v", got, err)
	}
}
