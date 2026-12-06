package ops

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// denyLocked makes sshd -T report the DenyGroups rule that 50-paddock.conf installs.
func denyLocked(e *env) {
	e.run.On(sshd, "-T").Return(system.Result{Stdout: []byte("port 22\ndenygroups paddock-locked\nusepam yes\n")}, nil)
}

func TestOwnerDisableLocksAccess(t *testing.T) {
	ctx := context.Background()
	e, web, owner := loginEnv(t)
	denyLocked(e)
	if v := runJob(t, web, "access.create", owner, AccessCreateArgs{VhostID: "v00001", Keys: []string{newSSHKey(t, "laptop")}}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create: %+v", v)
	}
	l := login(t, web, owner)
	admin := adminSession(t, e, web)
	ownerArgs := OwnerIDArgs{OwnerID: owner.OwnerID}

	mark := len(e.run.Calls())
	if err := web.Call(ctx, "owner.disable", admin, "", ownerArgs, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp,paddock-locked v00001") ||
		!slices.Contains(got, "/usr/bin/pkill --uid 1000000001 --exact sshd|sshd-session") {
		t.Errorf("disable commands = %q", got)
	}
	if !strings.Contains(allSQL(e, mark), "DROP USER IF EXISTS '"+l.User+"'@'localhost'") {
		t.Error("disabling kept the phpMyAdmin sign-on")
	}
	var view OwnerView
	if err := web.Call(ctx, "owner.get", admin, "", ownerArgs, &view); err != nil || !view.Disabled {
		t.Errorf("owner.get = %+v, %v", view, err)
	}
	wantCode(t, web.Call(ctx, "owner.get", owner, "", ownerArgs, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "access.password", owner, "", AccessPasswordArgs{VhostID: "v00001", Password: "a long enough password"}, nil), api.CodeForbidden)

	if v := runJob(t, web, "access.delete", admin, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("access.delete: %+v", v)
	}
	mark = len(e.run.Calls())
	if v := runJob(t, web, "access.create", admin, AccessCreateArgs{VhostID: "v00001", Password: "a long enough password"}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create while disabled: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -s /sbin/nologin -G paddock-sftp,paddock-locked v00001") {
		t.Errorf("a new account of a disabled owner is not locked: %q", got)
	}

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "owner.enable", admin, "", ownerArgs, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := e.run.Commands()[mark:], []string{"/usr/sbin/usermod -G paddock-sftp v00001"}; !slices.Equal(got, want) {
		t.Errorf("enable commands = %q", got)
	}
	var enabled OwnerView
	if err := web.Call(ctx, "owner.get", owner, "", ownerArgs, &enabled); err != nil || enabled.Disabled {
		t.Errorf("owner.get after enable = %+v, %v", enabled, err)
	}
	wantCode(t, web.Call(ctx, "owner.disable", owner, "", ownerArgs, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "owner.disable", admin, "", OwnerIDArgs{OwnerID: 999}, nil), api.CodeNotFound)
}

func TestDisabledOwnerStaysLocked(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	denyLocked(e)
	if v := runJob(t, web, "access.create", owner, AccessCreateArgs{VhostID: "v00001", Password: "a long enough password"}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create: %+v", v)
	}
	admin := adminSession(t, e, web)
	ownerArgs := OwnerIDArgs{OwnerID: owner.OwnerID}
	if err := web.Call(ctx, "owner.disable", admin, "", ownerArgs, nil); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &ReconcileResult{}); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp,paddock-locked v00001") {
		t.Errorf("reconcile left the account unlocked: %q", got)
	}

	e.run.OnCall(func(c system.Call) bool {
		return slices.Equal(c.Argv, []string{usermod, "-G", "paddock-sftp", "v00001"})
	}).
		Fail("usermod: cannot lock /etc/group")
	if err := web.Call(ctx, "owner.enable", admin, "", ownerArgs, nil); err == nil {
		t.Fatal("enable succeeded although unlocking failed")
	}
	o, err := e.store.GetOwner(ctx, owner.OwnerID)
	if err != nil || !o.Disabled {
		t.Errorf("owner = %+v, %v; want still disabled", o, err)
	}
}

func TestOwnerDisableNeedsSSHDRule(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	err := web.Call(ctx, "owner.disable", admin, "", OwnerIDArgs{OwnerID: owner.OwnerID}, nil)
	if apiErr := api.AsError(err); apiErr == nil || apiErr.Code != api.CodeApplyFailed || !strings.Contains(apiErr.Message, "bootstrap.sh") {
		t.Fatalf("disable without the sshd rule = %v", err)
	}
	if o, err := e.store.GetOwner(ctx, owner.OwnerID); err != nil || o.Disabled {
		t.Errorf("owner = %+v, %v; want still enabled", o, err)
	}
}
