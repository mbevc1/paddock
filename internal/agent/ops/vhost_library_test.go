package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func TestVhostLibrarySetting(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	on := VhostLibraryArgs{VhostID: "v00001", Enabled: true}
	wantJobError(t, runJob(t, web, "vhost.library.set", owner, on), api.CodeConflict)

	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	self := OwnerAccountArgs{OwnerID: o.ID}
	if v := runJob(t, web, "owner.library.enable", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("library: %+v", v)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantJobError(t, runJob(t, web, "vhost.library.set", stranger, on), api.CodeNotFound)

	dropIn := filepath.Join(e.root, "etc/systemd/system/paddock-php83-fpm@v00001.service.d/10-sandbox.conf")
	httpdDropIn := filepath.Join(e.root, "etc/systemd/system/paddock-httpd@v00001.service.d/10-sandbox.conf")
	pool := filepath.Join(e.root, "etc/paddock/fpm/v00001.conf")
	mark := len(e.run.Calls())
	if v := runJob(t, web, "vhost.library.set", owner, on); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	for file, want := range map[string]string{
		dropIn: "BindReadOnlyPaths=/srv/www/lib/o00001:/srv/lib/o00001\n",
		pool:   "php_admin_value[open_basedir] = /srv/www/v00001/:/srv/lib/o00001/\n",
	} {
		if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %q: %v", file, want, err)
		}
	}
	if b, _ := os.ReadFile(httpdDropIn); strings.Contains(string(b), "/srv/lib") {
		t.Error("the backend Apache got the library")
	}
	if fi, err := os.Stat(filepath.Join(e.root, "srv/lib")); err != nil || !fi.IsDir() {
		t.Errorf("/srv/lib: %v", err)
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/bin/systemctl restart paddock-php83-fpm@v00001.service") {
		t.Errorf("the pool was not restarted: %q", e.run.Commands()[mark:])
	}
	var d VhostDetail
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil ||
		d.Library != (VhostLibraryView{Available: true, Enabled: true, Path: "/srv/lib/o00001"}) {
		t.Errorf("vhost.get library = %+v, %v", d.Library, err)
	}
	var acct OwnerAccountDetail
	if err := web.Call(ctx, "owner.account.get", owner, "", self, &acct); err != nil || !slices.Equal(acct.LibraryReaders, []string{"shop.example.com"}) {
		t.Errorf("library readers = %q, %v", acct.LibraryReaders, err)
	}

	// Disabling the library turns the setting off before the folder goes.
	if v := runJob(t, web, "owner.library.disable", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("disable library: %+v", v)
	}
	if sv, err := e.store.GetVhost(ctx, 1); err != nil || sv.Library {
		t.Errorf("vhost still reads the library: %+v, %v", sv, err)
	}
	if b, err := os.ReadFile(dropIn); err != nil || strings.Contains(string(b), "/srv/lib") {
		t.Errorf("drop-in after disabling the library: %q, %v", b, err)
	}
}

func TestVhostLibrarySettingRollsBack(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "owner.library.enable", owner, OwnerAccountArgs{OwnerID: o.ID}); v.Status != state.JobSucceeded {
		t.Fatalf("library: %+v", v)
	}
	e.run.OnFunc(func(argv []string) bool {
		return strings.Join(argv, " ") == "/usr/bin/systemctl restart paddock-php83-fpm@v00001.service"
	}).Fail("boom").Times(1)
	wantJobError(t, runJob(t, web, "vhost.library.set", owner, VhostLibraryArgs{VhostID: "v00001", Enabled: true}), api.CodeApplyFailed)
	if sv, err := e.store.GetVhost(ctx, 1); err != nil || sv.Library {
		t.Errorf("setting left on: %+v, %v", sv, err)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "etc/systemd/system/paddock-php83-fpm@v00001.service.d/10-sandbox.conf")); err != nil || strings.Contains(string(b), "/srv/lib") {
		t.Errorf("drop-in left with the library: %v", err)
	}
}
