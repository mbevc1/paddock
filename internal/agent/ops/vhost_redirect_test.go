package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func redirectArgs(o state.Owner) VhostCreateArgs {
	return VhostCreateArgs{OwnerID: o.ID, PrimaryDomain: "old.example.com", Aliases: []string{"www.old.example.com"},
		Redirect: &RedirectArgs{URL: "https://new.example.com/blog", Code: 301, KeepPath: true}}
}

var frontOnly = []string{"/usr/sbin/apachectl configtest", "/usr/bin/systemctl reload httpd.service"}

// redirectVhost creates v00001 as a redirect and returns the command count after it.
func redirectVhost(t *testing.T) (*env, *agent.Client, *api.Actor, state.Owner, int) {
	t.Helper()
	e, web, owner, o := vhostEnv(t)
	if v := runJob(t, web, "vhost.create", owner, redirectArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	return e, web, owner, o, len(e.run.Calls())
}

func TestRedirectVhostCreate(t *testing.T) {
	e, _, _, _, _ := redirectVhost(t)
	if got := e.run.Commands(); !slices.Equal(got, frontOnly) {
		t.Errorf("commands:\n got %q\nwant %q", got, frontOnly)
	}
	if got := regularFiles(t, e.root); !slices.Equal(got, []string{"etc/httpd/conf.d/paddock-v00001.conf"}) {
		t.Errorf("files = %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001")); !os.IsNotExist(err) {
		t.Errorf("a redirect got a home: %v", err)
	}
	front := frontConfig(t, e)
	if !strings.Contains(front, `Redirect 301 / "https://new.example.com/blog/"`) || strings.Contains(front, "ProxyPass") ||
		!strings.Contains(front, "MDomain old.example.com www.old.example.com") {
		t.Errorf("front:\n%s", front)
	}
	sv := vhostState(t, e)
	if sv.Status != state.VhostActive || sv.Redirect == nil || sv.Redirect.URL != "https://new.example.com/blog/" {
		t.Errorf("state = %+v", sv)
	}
}

func TestRedirectVhostCreateRefusals(t *testing.T) {
	e, web, owner, o := vhostEnv(t)
	for name, tc := range map[string]struct {
		mutate func(*VhostCreateArgs)
		code   api.Code
	}{
		"PHP":           {func(a *VhostCreateArgs) { a.PHPVersion = "8.3" }, api.CodeInvalidArgument},
		"database":      {func(a *VhostCreateArgs) { a.Database = "app" }, api.CodeInvalidArgument},
		"code 307":      {func(a *VhostCreateArgs) { a.Redirect.Code = 307 }, api.CodeInvalidArgument},
		"relative URL":  {func(a *VhostCreateArgs) { a.Redirect.URL = "/blog" }, api.CodeInvalidArgument},
		"query kept":    {func(a *VhostCreateArgs) { a.Redirect.URL = "https://new.example.com/?a=1" }, api.CodeInvalidArgument},
		"to itself":     {func(a *VhostCreateArgs) { a.Redirect.URL = "https://www.old.example.com/" }, api.CodeInvalidArgument},
		"other owner":   {func(a *VhostCreateArgs) { a.OwnerID++ }, api.CodeForbidden},
		"bad alias":     {func(a *VhostCreateArgs) { a.Aliases = []string{"old.example.com"} }, api.CodeInvalidArgument},
		"no such owner": {func(a *VhostCreateArgs) { a.OwnerID = 0 }, api.CodeInvalidArgument},
	} {
		args := redirectArgs(o)
		r := *args.Redirect
		args.Redirect = &r
		tc.mutate(&args)
		v := runJob(t, web, "vhost.create", owner, args)
		if v.Status != state.JobFailed || v.Error == nil || v.Error.Code != tc.code {
			t.Errorf("%s: job = %+v, want %s", name, v, tc.code)
		}
	}
	if n, err := e.store.CountVhosts(context.Background(), o.ID); err != nil || n != 0 {
		t.Errorf("refused creates left %d vhosts, %v", n, err)
	}
}

// A redirect counts against max_vhosts like a site.
func TestRedirectVhostCountsAgainstLimit(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	l := state.DefaultLimits()
	l.MaxVhosts = 1
	if err := e.store.SetLimits(ctx, o.ID, l); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "vhost.create", owner, redirectArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	wantJobError(t, runJob(t, web, "vhost.create", owner, createArgs(o)), api.CodeLimitExceeded)
}

func TestRedirectVhostCreateRollsBack(t *testing.T) {
	e, web, owner, o := vhostEnv(t)
	e.run.On("/usr/sbin/apachectl", "configtest").Fail("Syntax error")
	wantJobError(t, runJob(t, web, "vhost.create", owner, redirectArgs(o)), api.CodeApplyFailed)
	if n, err := e.store.CountVhosts(context.Background(), o.ID); err != nil || n != 0 {
		t.Errorf("a failed create left %d vhosts, %v", n, err)
	}
	if got := regularFiles(t, e.root); len(got) != 0 {
		t.Errorf("a failed create left %q", got)
	}
}

func TestRedirectVhostSet(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o, mark := redirectVhost(t)
	set := VhostRedirectArgs{VhostID: "v00001", RedirectArgs: RedirectArgs{URL: "https://shop.example.com/sale?src=old", Code: 302}}
	if err := web.Call(ctx, "vhost.redirect.set", owner, "", set, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, frontOnly) {
		t.Errorf("commands = %q", got)
	}
	if front := frontConfig(t, e); !strings.Contains(front, `RedirectMatch 302 ^ "https://shop.example.com/sale?src=old"`) {
		t.Errorf("front:\n%s", front)
	}
	if sv := vhostState(t, e); *sv.Redirect != (state.Redirect{URL: "https://shop.example.com/sale?src=old", Code: 302}) {
		t.Errorf("state = %+v", sv.Redirect)
	}

	set.URL = "https://old.example.com/"
	wantCode(t, web.Call(ctx, "vhost.redirect.set", owner, "", set, nil), api.CodeInvalidArgument)
	stranger := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.ID + 1}
	set.URL = "https://new.example.com/"
	wantCode(t, web.Call(ctx, "vhost.redirect.set", stranger, "", set, nil), api.CodeNotFound)

	e.run.On("/usr/sbin/apachectl", "configtest").Fail("Syntax error")
	wantCode(t, web.Call(ctx, "vhost.redirect.set", owner, "", set, nil), api.CodeApplyFailed)
	if sv := vhostState(t, e); sv.Redirect.URL != "https://shop.example.com/sale?src=old" {
		t.Errorf("a failed change was recorded: %+v", sv.Redirect)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "shop.example.com/sale") {
		t.Errorf("a failed change kept its front:\n%s", front)
	}
}

func TestRedirectVhostSetRefusesSite(t *testing.T) {
	_, web, owner, _ := activeVhost(t)
	set := VhostRedirectArgs{VhostID: "v00001", RedirectArgs: RedirectArgs{URL: "https://new.example.com/", Code: 301}}
	wantCode(t, web.Call(context.Background(), "vhost.redirect.set", owner, "", set, nil), api.CodeConflict)
}

func TestRedirectVhostDisableAndDelete(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, mark := redirectVhost(t)
	if v := runJob(t, web, "vhost.disable", owner, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, frontOnly) {
		t.Errorf("disable commands = %q", got)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "RedirectMatch 503 ^/(?!\\.paddock-errors/)") || strings.Contains(front, "new.example.com") {
		t.Errorf("disabled front:\n%s", front)
	}
	if sv := vhostState(t, e); sv.Status != state.VhostSuspended || sv.SuspendedBy != state.SuspendedByOwner {
		t.Errorf("state = %+v", sv)
	}
	if v := runJob(t, web, "vhost.enable", owner, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("enable: %+v", v)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "Redirect 301 /") {
		t.Errorf("enabled front:\n%s", front)
	}

	mark = len(e.run.Calls())
	if v := runJob(t, web, "vhost.delete", owner, VhostDeleteArgs{VhostID: "v00001", Confirm: "old.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, frontOnly) {
		t.Errorf("delete commands = %q", got)
	}
	if got := regularFiles(t, e.root); len(got) != 0 {
		t.Errorf("delete left %q", got)
	}
	if _, err := e.store.GetVhost(ctx, 1); err == nil {
		t.Error("the deleted redirect is still recorded")
	}
}

// Operations on a site's files, PHP, databases, and accounts refuse a redirect.
func TestRedirectVhostRefusesSiteOps(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _, mark := redirectVhost(t)
	wantCode(t, web.Call(ctx, "db.create", owner, "", DBArgs{VhostID: "v00001", Suffix: "app"}, nil), api.CodeConflict)
	wantJobError(t, runJob(t, web, "access.create", owner, AccessCreateArgs{VhostID: "v00001", Password: "a long password 1"}), api.CodeConflict)
	wantJobError(t, runJob(t, web, "vhost.php.switch", owner, VhostPHPSwitchArgs{VhostID: "v00001", Version: "8.3"}), api.CodeConflict)
	wantCode(t, web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "error"}, nil), api.CodeConflict)
	admin := adminSession(t, e, web)
	wantJobError(t, runJob(t, web, "backup.run", admin, BackupRunArgs{VhostID: "v00001"}), api.CodeConflict)
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("refused operations ran %q", got)
	}
}

func TestRedirectVhostAliasesAndReconcile(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o, _ := redirectVhost(t)
	wantJobError(t, runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: "v00001", Aliases: []string{"new.example.com"}}),
		api.CodeInvalidArgument)
	if v := runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: "v00001", Aliases: []string{"old.example.net"}}); v.Status != state.JobSucceeded {
		t.Fatalf("aliases: %+v", v)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "ServerAlias old.example.net") || !strings.Contains(front, "Redirect 301 /") {
		t.Errorf("front:\n%s", front)
	}

	site := createArgs(o)
	if v := runJob(t, web, "vhost.create", owner, site); v.Status != state.JobSucceeded {
		t.Fatalf("site: %+v", v)
	}
	if err := os.Remove(filepath.Join(e.root, "etc/httpd/conf.d/paddock-v00001.conf")); err != nil {
		t.Fatal(err)
	}
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil || res.Vhosts != 2 || len(res.Errors) != 0 {
		t.Fatalf("reconcile.run = %+v, %v", res, err)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "Redirect 301 /") {
		t.Errorf("reconciled front:\n%s", front)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001")); !os.IsNotExist(err) {
		t.Errorf("reconcile gave the redirect a home: %v", err)
	}

	var list []VhostView
	if err := web.Call(ctx, "vhost.list", owner, "", VhostListArgs{}, &list); err != nil || len(list) != 2 {
		t.Fatalf("vhost.list = %+v, %v", list, err)
	}
	if r := list[0].Redirect; r == nil || r.Code != 301 || !r.KeepPath || list[1].Redirect != nil {
		t.Errorf("views = %+v, %+v", list[0], list[1])
	}
}

// The owner's SFTP account mounts the owner's sites and passes over a redirect.
func TestRedirectVhostStaysOutOfTheOwnerJail(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o, _ := redirectVhost(t)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("site: %+v", v)
	}
	var view OwnerAccountDetail
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.host.IDMaps.(*fakeIDMaps).targets(); !slices.Equal(got, []string{filepath.Join(e.root, "srv/jail/o00001/shop.example.com")}) {
		t.Errorf("mounts = %q", got)
	}
	if err := web.Call(ctx, "owner.account.get", owner, "", OwnerAccountArgs{OwnerID: o.ID}, &view); err != nil || !slices.Equal(view.Folders, []string{"shop.example.com"}) {
		t.Errorf("owner.account.get = %+v, %v", view, err)
	}
}
