package ops

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

var wantStorageOnCommands = []string{
	"/usr/sbin/groupadd -g 1000000001 v00001",
	"/usr/sbin/useradd -u 1000000001 -g 1000000001 -M -d /srv/www/v00001 -s /sbin/nologin -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 v00001",
	"/usr/sbin/xfs_quota -x -c project -s -p /srv/www/v00001 1 /srv/www",
	"/usr/sbin/xfs_quota -x -c limit -p bhard=10240m 1 /srv/www",
	"/usr/sbin/restorecon -RF /srv/www/v00001",
	"/usr/bin/systemctl mask user@1000000001.service",
	"/usr/bin/systemctl daemon-reload",
	"/usr/bin/systemctl enable --now srv-jail-v00001-old.example.com.mount",
}

var wantStorageOffCommands = []string{
	"/usr/bin/systemctl disable --now srv-jail-v00001-old.example.com.mount",
	"/usr/bin/systemctl unmask user@1000000001.service",
	"/usr/bin/systemctl daemon-reload",
	"/usr/bin/tar --create --gzip --numeric-owner --xattrs --selinux --acls --file /var/lib/paddock/agent/archive/v00001-20261117T120000Z.tar.gz --directory /srv/www v00001",
	"/usr/sbin/xfs_quota -x -c limit -p bhard=0 1 /srv/www",
	"/usr/sbin/xfs_quota -x -c project -C -p /srv/www/v00001 1 /srv/www",
	"/usr/sbin/userdel v00001",
	"/usr/sbin/groupdel v00001",
}

var wantStorageFiles = []string{
	"etc/httpd/conf.d/paddock-v00001.conf",
	"etc/systemd/system/paddock-owner-1.slice",
	"etc/systemd/system/srv-jail-v00001-old.example.com.mount",
	"etc/systemd/system/user-1000000001.slice.d/limits.conf",
}

func storageArgs(on bool) VhostStorageArgs { return VhostStorageArgs{VhostID: "v00001", On: on} }

func TestRedirectStorageOnAndOff(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, mark := redirectVhost(t)

	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, wantStorageOnCommands) {
		t.Errorf("on commands:\n got %q\nwant %q", got, wantStorageOnCommands)
	}
	if got := regularFiles(t, e.root); !slices.Equal(got, wantStorageFiles) {
		t.Errorf("files:\n got %q\nwant %q", got, wantStorageFiles)
	}
	for dir, mode := range map[string]fs.FileMode{
		"srv/www/v00001": 0o750, "srv/www/v00001/private": 0o700, "srv/www/v00001/transfer": 0o700,
		"srv/jail/v00001": 0o755, "srv/jail/v00001/old.example.com": 0o755,
	} {
		fi, err := os.Stat(filepath.Join(e.root, dir))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v", dir, fi, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001/public")); !os.IsNotExist(err) {
		t.Errorf("the private space got a public folder: %v", err)
	}
	if !slices.Contains(*e.chowns, chownCall{"v00001", 0, 1000000001}) ||
		!slices.Contains(*e.chowns, chownCall{"v00001/private", 1000000001, 1000000001}) ||
		!slices.Contains(*e.chowns, chownCall{"v00001/transfer", 1000000001, 1000000001}) {
		t.Errorf("chowns = %v", *e.chowns)
	}
	if sv := vhostState(t, e); !sv.Storage || sv.Status != state.VhostActive {
		t.Errorf("state = %+v", sv)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "Redirect 301 /") || strings.Contains(front, "ProxyPass") {
		t.Errorf("front:\n%s", front)
	}
	var list []VhostView
	if err := web.Call(ctx, "vhost.list", owner, "", VhostListArgs{}, &list); err != nil || len(list) != 1 || !list[0].Storage {
		t.Errorf("vhost.list = %+v, %v", list, err)
	}

	mark = len(e.run.Calls())
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on again: %+v", v)
	}
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("turning on an existing space ran %q", got)
	}

	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(false)); v.Status != state.JobSucceeded {
		t.Fatalf("off: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, wantStorageOffCommands) {
		t.Errorf("off commands:\n got %q\nwant %q", got, wantStorageOffCommands)
	}
	// The owner slice is shared by the owner's vhosts and stays.
	want := []string{"etc/httpd/conf.d/paddock-v00001.conf", "etc/systemd/system/paddock-owner-1.slice"}
	if got := regularFiles(t, filepath.Join(e.root, "etc")); !slices.Equal(prefixAll("etc/", got), want) {
		t.Errorf("files after off: %q", got)
	}
	for _, dir := range []string{"srv/www/v00001", "srv/jail/v00001"} {
		if _, err := os.Stat(filepath.Join(e.root, dir)); !os.IsNotExist(err) {
			t.Errorf("%s left behind: %v", dir, err)
		}
	}
	if sv := vhostState(t, e); sv.Storage {
		t.Errorf("state = %+v", sv)
	}
}

func TestRedirectStorageRollsBackEveryStep(t *testing.T) {
	for i, failing := range wantStorageOnCommands {
		t.Run(failing, func(t *testing.T) {
			e, web, owner, _, mark := redirectVhost(t)
			before := regularFiles(t, e.root)
			e.run.OnFunc(func(argv []string) bool { return strings.Join(argv, " ") == failing }).Fail("boom").Times(1)

			wantJobError(t, runJob(t, web, "vhost.storage.set", owner, storageArgs(true)), api.CodeApplyFailed)
			if got := regularFiles(t, e.root); !slices.Equal(got, before) {
				t.Errorf("files after rollback:\n got %q\nwant %q", got, before)
			}
			for _, dir := range []string{"srv/www/v00001", "srv/jail/v00001"} {
				if _, err := os.Stat(filepath.Join(e.root, dir)); !os.IsNotExist(err) {
					t.Errorf("%s left behind: %v", dir, err)
				}
			}
			if sv := vhostState(t, e); sv.Storage || sv.Status != state.VhostActive {
				t.Errorf("state = %+v", sv)
			}

			cmds := e.run.Commands()[mark:]
			if !slices.Equal(cmds[:i+1], wantStorageOnCommands[:i+1]) {
				t.Fatalf("forward commands = %q", cmds[:i+1])
			}
			undone := cmds[i+1:]
			if strings.Contains(failing, "enable --now") {
				if undo := strings.Replace(failing, "enable --now", "disable --now", 1); !slices.Contains(undone, undo) {
					t.Errorf("failed %q not undone; rollback ran %q", failing, undone)
				}
			}
			for _, done := range wantStorageOnCommands[:i] {
				if undo, ok := undoOf[done]; ok && !slices.Contains(undone, undo) {
					t.Errorf("%q not undone; rollback ran %q", done, undone)
				}
			}
		})
	}
}

func TestRedirectStorageRefusals(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("site: %+v", v)
	}
	mark := len(e.run.Calls())
	wantJobError(t, runJob(t, web, "vhost.storage.set", owner, VhostStorageArgs{VhostID: "v00002", On: true}), api.CodeConflict)
	wantJobError(t, runJob(t, web, "vhost.storage.set", owner, VhostStorageArgs{VhostID: "v00009", On: true}), api.CodeNotFound)
	other, err := e.store.CreateOwner(ctx, "other", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	stranger := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: other.ID}
	wantJobError(t, runJob(t, web, "vhost.storage.set", stranger, storageArgs(true)), api.CodeNotFound)
	sync := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: o.ID, Primary: 7, Users: []OwnerUserState{{ID: 7}, {ID: 8}}}}}
	if err := web.Call(ctx, "owner.users.sync", nil, "", sync, nil); err != nil {
		t.Fatal(err)
	}
	collab := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.ID}
	wantCode(t, web.Call(ctx, "vhost.storage.set", collab, "", storageArgs(true), nil), api.CodeForbidden)
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("refused operations ran %q", got)
	}

	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	e.host.dumping = map[string]bool{"v00001": true}
	wantJobError(t, runJob(t, web, "vhost.storage.set", owner, storageArgs(false)), api.CodeConflict)
	if sv := vhostState(t, e); !sv.Storage {
		t.Errorf("state = %+v", sv)
	}
}

// With its private space on, a redirect takes an SFTP account, but still no databases.
func TestRedirectStorageTakesAnSFTPAccount(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	if v := runJob(t, web, "access.create", owner, AccessCreateArgs{VhostID: "v00001", Keys: []string{newSSHKey(t, "k")}}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create: %+v", v)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/ssh/authorized_keys/v00001")); err != nil {
		t.Errorf("authorized keys: %v", err)
	}
	wantCode(t, web.Call(ctx, "db.create", owner, "", DBArgs{VhostID: "v00001", Suffix: "app"}, nil), api.CodeConflict)

	var usage OwnerUsage
	if err := web.Call(ctx, "usage.get", owner, "", UsageArgs{OwnerID: owner.OwnerID}, &usage); err != nil ||
		len(usage.Vhosts) != 1 || usage.Vhosts[0].VhostID != "v00001" {
		t.Errorf("usage.get = %+v, %v", usage, err)
	}

	denyLocked(e)
	admin := adminSession(t, e, web)
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "owner.disable", admin, "", OwnerIDArgs{OwnerID: owner.OwnerID}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Contains(got, "/usr/sbin/usermod -G paddock-sftp,paddock-locked v00001") {
		t.Errorf("disabling the owner left the SFTP account open: %q", got)
	}
	if err := web.Call(ctx, "owner.enable", admin, "", OwnerIDArgs{OwnerID: owner.OwnerID}, nil); err != nil {
		t.Fatal(err)
	}

	var restored RestoredAccounts
	in := Accounts{SFTP: map[string]string{"v00001": shopHash}, MariaDB: map[string]string{"v00001": dbHash}}
	if err := e.client(0).Call(ctx, "backup.restore-accounts", nil, "", in, &restored); err != nil ||
		restored.SFTP != 1 || restored.MariaDB != 0 || !slices.Equal(restored.Skipped, []string{"mariadb:v00001"}) {
		t.Errorf("restored = %+v, %v", restored, err)
	}

	mark = len(e.run.Calls())
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(false)); v.Status != state.JobSucceeded {
		t.Fatalf("off: %+v", v)
	}
	cmds := e.run.Commands()[mark:]
	if !slices.Contains(cmds, "/usr/sbin/usermod -s /sbin/nologin -G  -L v00001") || !slices.Contains(cmds, "/usr/bin/pkill --uid 1000000001 --exact sshd|sshd-session") {
		t.Errorf("the SFTP account was not locked and its sessions ended: %q", cmds)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/ssh/authorized_keys/v00001")); !os.IsNotExist(err) {
		t.Errorf("authorized keys left behind: %v", err)
	}
	if _, err := e.store.AccessAccountOf(ctx, 1); err == nil {
		t.Error("the SFTP account is still recorded")
	}
}

func TestRedirectStorageGoesWithTheRedirect(t *testing.T) {
	e, web, owner, _, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	mark := len(e.run.Calls())
	if v := runJob(t, web, "vhost.delete", owner, VhostDeleteArgs{VhostID: "v00001", Confirm: "old.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v)
	}
	want := append(slices.Clone(wantStorageOffCommands), frontOnly...)
	if got := e.run.Commands()[mark:]; !slices.Equal(got, want) {
		t.Errorf("delete commands:\n got %q\nwant %q", got, want)
	}
	if got := regularFiles(t, filepath.Join(e.root, "etc")); !slices.Equal(got, []string{"systemd/system/paddock-owner-1.slice"}) {
		t.Errorf("delete left %q", got)
	}
}

// The owner's SFTP account mounts a redirect's private space like a site's files.
func TestRedirectStorageInTheOwnerJail(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.host.IDMaps.(*fakeIDMaps).targets(); !slices.Equal(got, []string{filepath.Join(e.root, "srv/jail/o00001/old.example.com")}) {
		t.Errorf("mounts = %q", got)
	}
	var view OwnerAccountDetail
	if err := web.Call(ctx, "owner.account.get", owner, "", OwnerAccountArgs{OwnerID: o.ID}, &view); err != nil || !slices.Equal(view.Folders, []string{"old.example.com"}) {
		t.Errorf("owner.account.get = %+v, %v", view, err)
	}
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(false)); v.Status != state.JobSucceeded {
		t.Fatalf("off: %+v", v)
	}
	jail := filepath.Join(e.root, "srv/jail/o00001/old.example.com")
	if got := e.host.IDMaps.(*fakeIDMaps).unmounted; !slices.Equal(got, []string{jail}) {
		t.Errorf("unmounted = %q", got)
	}
	if _, err := os.Stat(jail); !os.IsNotExist(err) {
		t.Errorf("%s left behind: %v", jail, err)
	}
}

func TestRedirectStorageReconcile(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.storage.set", owner, storageArgs(true)); v.Status != state.JobSucceeded {
		t.Fatalf("on: %+v", v)
	}
	for _, p := range []string{"srv/www/v00001/private", "srv/www/v00001/transfer", "etc/systemd/system/srv-jail-v00001-old.example.com.mount"} {
		if err := os.RemoveAll(filepath.Join(e.root, p)); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(e.run.Calls())
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil || res.Vhosts != 1 || len(res.Errors) != 0 {
		t.Fatalf("reconcile.run = %+v, %v", res, err)
	}
	want := append(slices.Clone(wantStorageFiles), "etc/systemd/system/paddock-php83-fpm@.service", "etc/paddock/nftables.conf")
	slices.Sort(want)
	if got := regularFiles(t, e.root); !slices.Equal(got, want) {
		t.Errorf("files:\n got %q\nwant %q", got, want)
	}
	for _, d := range []string{"private", "transfer"} {
		if fi, err := os.Stat(filepath.Join(e.root, "srv/www/v00001", d)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v", d, fi, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001/public")); !os.IsNotExist(err) {
		t.Errorf("reconcile gave the private space a public folder: %v", err)
	}
	cmds := e.run.Commands()[mark:]
	for _, want := range []string{
		"/usr/bin/systemctl daemon-reload",
		"/usr/bin/systemctl enable --now srv-jail-v00001-old.example.com.mount",
		"/usr/sbin/xfs_quota -x -c limit -p bhard=10240m 1 /srv/www",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("reconcile did not run %q: %q", want, cmds)
		}
	}
	for _, c := range cmds {
		if strings.Contains(c, "fpm") || strings.Contains(c, "paddock-httpd@") {
			t.Errorf("reconcile ran %q on a redirect", c)
		}
	}
}
