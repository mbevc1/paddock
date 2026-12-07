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

const plainHTTPProxy = "RequestHeader set X-Forwarded-Proto http\n"

func httpsRedirect(t *testing.T, web *agent.Client, owner *api.Actor) bool {
	t.Helper()
	var d VhostDetail
	if err := web.Call(context.Background(), "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil {
		t.Fatal(err)
	}
	return d.HTTPSRedirect
}

func TestVhostHTTPSRedirect(t *testing.T) {
	ctx := context.Background()
	e, web, owner, mark := activeVhost(t)
	if !httpsRedirect(t, web, owner) {
		t.Error("a new site does not redirect to HTTPS")
	}
	if front := frontConfig(t, e); !strings.Contains(front, "MDRequireHttps permanent") || strings.Contains(front, plainHTTPProxy) {
		t.Errorf("default front:\n%s", front)
	}

	off := VhostHTTPSRedirectArgs{VhostID: "v00001"}
	if err := web.Call(ctx, "vhost.https_redirect.set", owner, "", off, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, frontOnly) {
		t.Errorf("commands = %q", got)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "MDRequireHttps off") || !strings.Contains(front, plainHTTPProxy) {
		t.Errorf("front without the redirect:\n%s", front)
	}
	if !vhostState(t, e).AllowHTTP || httpsRedirect(t, web, owner) {
		t.Error("the setting was not recorded")
	}
	mark = len(e.run.Calls())
	if err := web.Call(ctx, "vhost.https_redirect.set", owner, "", off, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("an unchanged setting ran %q", got)
	}

	if v := runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: "v00001", Aliases: []string{"shop.example.net"}}); v.Status != state.JobSucceeded {
		t.Fatalf("aliases: %+v", v)
	}
	if err := os.Remove(filepath.Join(e.root, "etc/httpd/conf.d/paddock-v00001.conf")); err != nil {
		t.Fatal(err)
	}
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil || len(res.Errors) != 0 {
		t.Fatalf("reconcile.run = %+v, %v", res, err)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "ServerAlias shop.example.net") || !strings.Contains(front, plainHTTPProxy) {
		t.Errorf("reconciled front:\n%s", front)
	}

	if err := web.Call(ctx, "vhost.https_redirect.set", owner, "", VhostHTTPSRedirectArgs{VhostID: "v00001", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "MDRequireHttps permanent") || strings.Contains(front, plainHTTPProxy) {
		t.Errorf("front with the redirect back:\n%s", front)
	}
	if vhostState(t, e).AllowHTTP || !httpsRedirect(t, web, owner) {
		t.Error("turning the redirect back on was not recorded")
	}
}

func TestVhostHTTPSRedirectRollsBack(t *testing.T) {
	e, web, owner, _ := activeVhost(t)
	before := frontConfig(t, e)
	e.run.On("/usr/sbin/apachectl", "configtest").Fail("Syntax error")
	wantCode(t, web.Call(context.Background(), "vhost.https_redirect.set", owner, "", VhostHTTPSRedirectArgs{VhostID: "v00001"}, nil),
		api.CodeApplyFailed)
	if vhostState(t, e).AllowHTTP {
		t.Error("a failed change was recorded")
	}
	if front := frontConfig(t, e); front != before {
		t.Errorf("a failed change kept its front:\n%s", front)
	}
}

func TestVhostHTTPSRedirectWhileDisabled(t *testing.T) {
	e, web, owner, _ := activeVhost(t)
	if v := runJob(t, web, "vhost.disable", owner, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	if err := web.Call(context.Background(), "vhost.https_redirect.set", owner, "", VhostHTTPSRedirectArgs{VhostID: "v00001"}, nil); err != nil {
		t.Fatal(err)
	}
	front := frontConfig(t, e)
	port80, _, _ := strings.Cut(front, "<VirtualHost *:443>")
	if !strings.Contains(port80, "RedirectMatch 503") || strings.Contains(front, "ProxyPass        / ") {
		t.Errorf("disabled front:\n%s", front)
	}
}

func TestVhostHTTPSRedirectRefusals(t *testing.T) {
	ctx := context.Background()
	_, web, _, _ := activeVhost(t)
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "vhost.https_redirect.set", stranger, "", VhostHTTPSRedirectArgs{VhostID: "v00001"}, nil), api.CodeNotFound)

	_, rweb, rowner, _, _ := redirectVhost(t)
	wantCode(t, rweb.Call(ctx, "vhost.https_redirect.set", rowner, "", VhostHTTPSRedirectArgs{VhostID: "v00001"}, nil), api.CodeConflict)
}

func TestVhostCreateWithoutHTTPSRedirect(t *testing.T) {
	e, web, owner, o := vhostEnv(t)
	args := createArgs(o)
	args.AllowHTTP = true
	if v := runJob(t, web, "vhost.create", owner, args); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	if !vhostState(t, e).AllowHTTP || httpsRedirect(t, web, owner) {
		t.Error("the setting was not recorded")
	}
	if front := frontConfig(t, e); !strings.Contains(front, "MDRequireHttps off") || !strings.Contains(front, plainHTTPProxy) {
		t.Errorf("front:\n%s", front)
	}

	r := redirectArgs(o)
	r.PrimaryDomain, r.Aliases, r.AllowHTTP = "promo.example.com", nil, true
	wantJobError(t, runJob(t, web, "vhost.create", owner, r), api.CodeInvalidArgument)
}
