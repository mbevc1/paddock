package ops

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

var wantOwnerAccountCreate = []string{
	"/usr/sbin/groupadd -g 1000100001 o00001",
	"/usr/sbin/useradd -u 1000100001 -g 1000100001 -G paddock-sftp -M -d /srv/jail/o00001 -s /sbin/nologin -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 o00001",
	"/usr/bin/systemctl mask user@1000100001.service",
	"/usr/bin/systemctl daemon-reload",
}

func ownerAccountEnv(t *testing.T) (*env, state.Owner) {
	t.Helper()
	e := newEnv(t)
	o, err := e.store.CreateOwner(context.Background(), "acme", state.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return e, o
}

func TestOwnerAccountCreateAndDelete(t *testing.T) {
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	root := e.client(0)
	key := newSSHKey(t, "laptop")

	var v OwnerAccountView
	if err := root.Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{key}}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Account != "o00001" || v.UID != 1000100001 || v.Keys != 1 || v.OwnerID != o.ID {
		t.Errorf("view = %+v", v)
	}
	if got := e.run.Commands(); !slices.Equal(got, wantOwnerAccountCreate) {
		t.Errorf("create commands:\n got %q\nwant %q", got, wantOwnerAccountCreate)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "etc/ssh/authorized_keys/o00001")); err != nil || string(b) != key+"\n" {
		t.Errorf("authorized_keys = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/systemd/system/user-1000100001.slice.d/limits.conf")); err != nil {
		t.Errorf("login slice: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(e.root, "srv/jail/o00001")); err != nil || !fi.IsDir() {
		t.Errorf("jail: %v", err)
	}
	wantCode(t, root.Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeConflict)
	wantCode(t, root.Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "nobody"}, nil), api.CodeNotFound)
	wantCode(t, root.Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{"ssh-rsa AAAA"}}, nil), api.CodeInvalidArgument)
	wantCode(t, e.client(990).Call(ctx, "owner.account.create", &api.Actor{UserID: 1, Role: api.RoleAdmin}, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeForbidden)

	admin := adminSession(t, e, root)
	web := e.client(webUID)
	wantCode(t, web.Call(ctx, "owner.delete", admin, "", OwnerIDArgs{OwnerID: o.ID}, nil), api.CodeConflict)

	spool := writeMailSpool(t, e, "o00001")
	mark := len(e.run.Calls())
	if err := root.Call(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/usr/sbin/usermod -s /sbin/nologin -G  -L o00001",
		"/usr/bin/pkill --uid 1000100001 --exact sshd|sshd-session",
		"/usr/sbin/userdel o00001",
		"/usr/sbin/groupdel o00001",
		"/usr/bin/systemctl unmask user@1000100001.service",
		"/usr/bin/systemctl daemon-reload",
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, want) {
		t.Errorf("delete commands:\n got %q\nwant %q", got, want)
	}
	for _, rel := range []string{"srv/jail/o00001", "etc/ssh/authorized_keys/o00001", "etc/systemd/system/user-1000100001.slice.d/limits.conf", strings.TrimPrefix(spool, e.root+"/")} {
		if _, err := os.Lstat(filepath.Join(e.root, rel)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left: %v", rel, err)
		}
	}
	if _, err := e.store.GetOwnerAccount(ctx, o.ID); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("account still in state: %v", err)
	}
	wantCode(t, root.Call(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeNotFound)
}

func TestOwnerAccountCreateRollsBack(t *testing.T) {
	for _, failing := range wantOwnerAccountCreate {
		t.Run(failing, func(t *testing.T) {
			ctx := context.Background()
			e, o := ownerAccountEnv(t)
			before := regularFiles(t, e.root)
			e.run.OnFunc(func(argv []string) bool { return strings.Join(argv, " ") == failing }).Fail("boom").Times(1)
			wantCode(t, e.client(0).Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{newSSHKey(t, "k")}}, nil), api.CodeApplyFailed)
			if got := regularFiles(t, e.root); !slices.Equal(got, before) {
				t.Errorf("files after rollback:\n got %q\nwant %q", got, before)
			}
			if _, err := os.Stat(filepath.Join(e.root, "srv/jail/o00001")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("jail left: %v", err)
			}
			if _, err := e.store.GetOwnerAccount(ctx, o.ID); !errors.Is(err, state.ErrNotFound) {
				t.Errorf("account left in state: %v", err)
			}
			cmds := e.run.Commands()
			i := slices.Index(cmds, failing)
			undone := cmds[i+1:]
			if i >= 1 && !slices.Contains(undone, "/usr/sbin/groupdel o00001") {
				t.Errorf("group not removed; rollback ran %q", undone)
			}
			if i >= 2 && !slices.Contains(undone, "/usr/sbin/userdel o00001") {
				t.Errorf("user not removed; rollback ran %q", undone)
			}
			if i >= 3 && !slices.Contains(undone, "/usr/bin/systemctl unmask user@1000100001.service") {
				t.Errorf("user@ not unmasked; rollback ran %q", undone)
			}
		})
	}
}

func TestOwnerAccountFollowsTheOwnersLock(t *testing.T) {
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	denyLocked(e)
	if err := e.store.SetOwnerDisabled(ctx, o.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.run.Commands(), "/usr/sbin/useradd -u 1000100001 -g 1000100001 -G paddock-sftp,paddock-locked -M -d /srv/jail/o00001 -s /sbin/nologin -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 o00001") {
		t.Errorf("a disabled owner's new account is not locked: %q", e.run.Commands())
	}

	mark := len(e.run.Calls())
	if _, err := Reconcile(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp,paddock-locked o00001") {
		t.Errorf("reconcile left the account unlocked: %q", got)
	}

	admin := adminSession(t, e, e.client(0))
	web := e.client(webUID)
	mark = len(e.run.Calls())
	if err := web.Call(ctx, "owner.enable", admin, "", OwnerIDArgs{OwnerID: o.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp o00001") {
		t.Errorf("enable left the account locked: %q", got)
	}
	mark = len(e.run.Calls())
	if err := web.Call(ctx, "owner.disable", admin, "", OwnerIDArgs{OwnerID: o.ID}, nil); err != nil {
		t.Fatal(err)
	}
	got := e.run.Commands()[mark:]
	if !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp,paddock-locked o00001") ||
		!slices.Contains(got, "/usr/bin/pkill --uid 1000100001 --exact sshd|sshd-session") {
		t.Errorf("disable did not lock the account and end its sessions: %q", got)
	}
}
