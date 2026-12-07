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

func TestOwnerLibrary(t *testing.T) {
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	maps := e.host.IDMaps.(*fakeIDMaps)
	web := e.client(webUID)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: o.ID}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	self := OwnerAccountArgs{OwnerID: o.ID}

	wantJobError(t, runJob(t, web, "owner.library.create", owner, self), api.CodeConflict)
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "owner.library.create", stranger, self), api.CodeForbidden)

	mark := len(e.run.Calls())
	if v := runJob(t, web, "owner.library.create", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	want := []string{
		"/usr/sbin/xfs_quota -x -c project -s -p /srv/www/lib/o00001 100001 /srv/www",
		"/usr/sbin/xfs_quota -x -c project -s -p /srv/www/lib/o00001-transfer 100001 /srv/www",
		"/usr/sbin/xfs_quota -x -c limit -p bhard=10240m 100001 /srv/www",
		"/usr/sbin/restorecon -RF /srv/www/lib/o00001 /srv/www/lib/o00001-transfer",
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, want) {
		t.Errorf("create commands:\n got %q\nwant %q", got, want)
	}
	if fi, err := os.Stat(filepath.Join(e.root, "srv/www/lib/o00001")); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Errorf("library folder: %v, %v", fi, err)
	}
	lib := filepath.Join(e.root, "srv/jail/o00001/lib")
	if !slices.Contains(maps.binds, filepath.Join(e.root, "srv/www/lib/o00001")+" "+lib) {
		t.Errorf("binds = %q", maps.binds)
	}
	if len(maps.mounts) != 0 {
		t.Errorf("the library took an ID-mapped mount: %+v", maps.mounts)
	}
	var d OwnerAccountDetail
	if err := web.Call(ctx, "owner.account.get", owner, "", self, &d); err != nil || !d.Library {
		t.Errorf("detail = %+v, %v", d, err)
	}
	wantJobError(t, runJob(t, web, "owner.library.create", owner, self), api.CodeConflict)

	u, err := ownerUsage(ctx, e.store, o.ID, measurement{disk: map[int]int64{100001: 4096}})
	if err != nil || !u.Library || u.LibraryBytes != 4096 || u.TotalBytes != 4096 {
		t.Errorf("usage = %+v, %v", u, err)
	}
	if err := setWriteLimits(ctx, e.store, e.host, u, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.run.Commands(), "/usr/sbin/xfs_quota -x -c limit -p bhard=4k 100001 /srv/www") {
		t.Error("freezing the owner left the library's limit")
	}

	admin := adminSession(t, e, e.client(0))
	wantCode(t, web.Call(ctx, "owner.delete", admin, "", OwnerIDArgs{OwnerID: o.ID}, nil), api.CodeConflict)

	mark = len(e.run.Calls())
	if _, err := Reconcile(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/xfs_quota -x -c limit -p bhard=10240m 100001 /srv/www") {
		t.Errorf("reconcile did not align the library's limit: %q", e.run.Commands()[mark:])
	}

	// A restarted agent mounts lib/ again.
	if err := os.WriteFile(e.host.FS.MountInfo, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	maps.binds = nil
	RestoreOwnerJails(ctx, e.store, e.host, e.host.logger())
	if len(maps.binds) != 2 {
		t.Errorf("restore binds = %q", maps.binds)
	}

	mark = len(e.run.Calls())
	if v := runJob(t, web, "owner.library.remove", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	cmds := e.run.Commands()[mark:]
	if len(cmds) != 4 || cmds[3] != "/usr/sbin/xfs_quota -x -c project -C -p /srv/www/lib/o00001-transfer 100001 /srv/www" ||
		!strings.HasPrefix(cmds[0], "/usr/bin/tar --create") || !strings.Contains(cmds[0], "/lib-o00001-") ||
		!strings.HasSuffix(cmds[0], "--directory /srv/www lib/o00001") ||
		cmds[1] != "/usr/sbin/xfs_quota -x -c limit -p bhard=0 100001 /srv/www" ||
		cmds[2] != "/usr/sbin/xfs_quota -x -c project -C -p /srv/www/lib/o00001 100001 /srv/www" {
		t.Errorf("delete commands = %q", cmds)
	}
	if !slices.Contains(maps.unmounted, lib) {
		t.Errorf("lib/ not unmounted: %q", maps.unmounted)
	}
	for _, p := range []string{"srv/www/lib/o00001", "srv/www/lib/o00001-transfer", "srv/jail/o00001/lib", "srv/jail/o00001/lib-transfer"} {
		if _, err := os.Stat(filepath.Join(e.root, p)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left: %v", p, err)
		}
	}
	if has, err := e.store.HasOwnerLibrary(ctx, o.ID); err != nil || has {
		t.Errorf("library still in state: %v, %v", has, err)
	}
	wantJobError(t, runJob(t, web, "owner.library.remove", owner, self), api.CodeNotFound)
}

func TestOwnerLibraryCreateRollsBack(t *testing.T) {
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	e.run.OnFunc(func(argv []string) bool { return argv[0] == restorecon }).Fail("boom").Times(1)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: o.ID}
	wantJobError(t, runJob(t, e.client(webUID), "owner.library.create", owner, OwnerAccountArgs{OwnerID: o.ID}), api.CodeApplyFailed)
	cmds := e.run.Commands()
	for _, want := range []string{
		"/usr/sbin/xfs_quota -x -c limit -p bhard=0 100001 /srv/www",
		"/usr/sbin/xfs_quota -x -c project -C -p /srv/www/lib/o00001 100001 /srv/www",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("rollback lacks %q: %q", want, cmds)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/lib/o00001")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("library folder left: %v", err)
	}
	if has, _ := e.store.HasOwnerLibrary(ctx, o.ID); has {
		t.Error("library left in state")
	}
}
