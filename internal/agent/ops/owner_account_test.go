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
	"github.com/mbevc1/paddock/internal/system"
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
	o, err := e.store.CreateOwner(context.Background(), "acme", multiSiteLimits())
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
	if err := root.Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{key}}, &v); err != nil {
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
	wantCode(t, root.Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeConflict)
	wantCode(t, root.Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "nobody"}, nil), api.CodeNotFound)
	wantCode(t, root.Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{"ssh-rsa AAAA"}}, nil), api.CodeInvalidArgument)
	admin := adminSession(t, e, root)
	wantJobError(t, runJob(t, e.client(webUID), "owner.account.create", admin, OwnerAccountArgs{Owner: "acme", Keys: []string{key}}), api.CodeInvalidArgument)

	web := e.client(webUID)
	wantCode(t, web.Call(ctx, "owner.delete", admin, "", OwnerIDArgs{OwnerID: o.ID}, nil), api.CodeConflict)

	spool := writeMailSpool(t, e, "o00001")
	mark := len(e.run.Calls())
	if err := root.Await(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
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
	wantCode(t, root.Await(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeNotFound)
}

func TestOwnerAccountCreateRollsBack(t *testing.T) {
	for _, failing := range wantOwnerAccountCreate {
		t.Run(failing, func(t *testing.T) {
			ctx := context.Background()
			e, o := ownerAccountEnv(t)
			before := regularFiles(t, e.root)
			e.run.OnFunc(func(argv []string) bool { return strings.Join(argv, " ") == failing }).Fail("boom").Times(1)
			wantCode(t, e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme", Keys: []string{newSSHKey(t, "k")}}, nil), api.CodeApplyFailed)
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
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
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

func TestOwnerAccountFromThePanel(t *testing.T) {
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	web := e.client(webUID)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: o.ID}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	self := OwnerAccountArgs{OwnerID: o.ID}

	var d OwnerAccountDetail
	if err := web.Call(ctx, "owner.account.get", owner, "", self, &d); err != nil || d.Exists || d.Account != "o00001" {
		t.Fatalf("before create: %+v, %v", d, err)
	}
	wantCode(t, web.Call(ctx, "owner.account.get", stranger, "", self, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "owner.account.get", owner, "", OwnerAccountArgs{Owner: "acme"}, nil), api.CodeInvalidArgument)
	wantJobError(t, runJob(t, web, "owner.account.create", owner, self), api.CodeInvalidArgument)
	wantJobError(t, runJob(t, web, "owner.account.create", owner, OwnerAccountArgs{OwnerID: o.ID, Password: "short"}), api.CodeInvalidArgument)
	wantJobError(t, runJob(t, web, "owner.account.create", stranger, OwnerAccountArgs{OwnerID: o.ID, Password: "a long enough password"}), api.CodeForbidden)

	mark := len(e.run.Calls())
	if v := runJob(t, web, "owner.account.create", owner, OwnerAccountArgs{OwnerID: o.ID, Password: "a long enough password"}); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	if !slices.ContainsFunc(e.run.Calls()[mark:], func(c system.Call) bool {
		return slices.Equal(c.Argv, []string{chpasswd}) && string(c.Stdin) == "o00001:a long enough password\n"
	}) {
		t.Errorf("no chpasswd with the password on stdin: %q", e.run.Commands()[mark:])
	}

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "owner.account.password", owner, "", OwnerAccountArgs{OwnerID: o.ID, Password: "another long password"}, nil); err != nil {
		t.Fatal(err)
	}
	if calls := e.run.Calls()[mark:]; len(calls) != 1 || string(calls[0].Stdin) != "o00001:another long password\n" {
		t.Errorf("password calls = %+v", calls)
	}
	wantCode(t, web.Call(ctx, "owner.account.password", stranger, "", OwnerAccountArgs{OwnerID: o.ID, Password: "another long password"}, nil), api.CodeForbidden)

	key := newSSHKey(t, "laptop")
	var added AccessKeyResult
	if err := web.Call(ctx, "owner.account.key.add", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, &added); err != nil {
		t.Fatal(err)
	}
	keysFile := filepath.Join(e.root, "etc/ssh/authorized_keys/o00001")
	if b, err := os.ReadFile(keysFile); err != nil || string(b) != key+"\n" {
		t.Errorf("authorized_keys = %q, %v", b, err)
	}
	wantCode(t, web.Call(ctx, "owner.account.key.add", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, nil), api.CodeConflict)
	events, err := e.store.ListEvents(ctx, 0, 100)
	if err != nil || !slices.ContainsFunc(events, func(ev state.Event) bool {
		return ev.Kind == state.EventSSHKeyAdded && ev.Message == "SSH key "+added.Fingerprint+" added to o00001"
	}) {
		t.Errorf("no key-added event: %+v, %v", events, err)
	}
	if err := web.Call(ctx, "owner.account.get", owner, "", self, &d); err != nil || !d.Exists || len(d.Keys) != 1 || d.Keys[0].Fingerprint != added.Fingerprint {
		t.Errorf("after key add: %+v, %v", d, err)
	}
	const endSessions = "/usr/bin/pkill --uid 1000100001 --exact sshd|sshd-session"
	mark = len(e.run.Calls())
	if err := web.Call(ctx, "owner.account.key.remove", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(keysFile); err != nil || len(b) != 0 {
		t.Errorf("authorized_keys after remove = %q, %v", b, err)
	}
	if !slices.Contains(e.run.Commands()[mark:], endSessions) {
		t.Errorf("removing a key left the account's SSH sessions open: %q", e.run.Commands()[mark:])
	}

	if err := web.Call(ctx, "owner.account.key.add", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keysFile, []byte(key+"\n"+newSSHKey(t, "by hand")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mark = len(e.run.Calls())
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(keysFile); string(b) != key+"\n" {
		t.Errorf("reconcile left authorized_keys = %q", b)
	}
	if !slices.Contains(e.run.Commands()[mark:], endSessions) {
		t.Error("reconcile removed a key by hand but left the account's SSH sessions open")
	}
	mark = len(e.run.Calls())
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(e.run.Commands()[mark:], endSessions) {
		t.Error("a reconcile that removed nothing ended SSH sessions")
	}
	if err := web.Call(ctx, "owner.account.key.remove", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "owner.account.key.remove", owner, "", OwnerAccountKeyArgs{OwnerID: o.ID, PublicKey: key}, nil), api.CodeNotFound)

	if v := runJob(t, web, "owner.account.delete", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v)
	}
	if err := web.Call(ctx, "owner.account.get", owner, "", self, &d); err != nil || d.Exists {
		t.Errorf("after delete: %+v, %v", d, err)
	}
	wantCode(t, web.Call(ctx, "owner.account.password", owner, "", OwnerAccountArgs{OwnerID: o.ID, Password: "another long password"}, nil), api.CodeNotFound)
}
