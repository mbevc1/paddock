package ops

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
)

const tempDomain = "staging.example.net"

var tempNamePattern = regexp.MustCompile(`^[a-z][a-z2-7]{9}\.staging\.example\.net$`)

// tempEnv is an active site, shop.example.com, on a server whose temporary domain is set.
func tempEnv(t *testing.T) (*env, *api.Actor) {
	t.Helper()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	if err := web.Call(context.Background(), "tempdomain.set", admin, "", TempDomainArgs{Domain: tempDomain}, nil); err != nil {
		t.Fatal(err)
	}
	return e, owner
}

func TestTempNameOnAndOff(t *testing.T) {
	ctx := context.Background()
	e, owner := tempEnv(t)
	web := e.client(webUID)
	var d TempDomainView
	if err := web.Call(ctx, "tempdomain.get", owner, "", struct{}{}, &d); err != nil || d.Domain != tempDomain {
		t.Errorf("tempdomain.get = %+v, %v", d, err)
	}

	mark := len(e.run.Calls())
	if err := web.Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00001", On: true}, nil); err != nil {
		t.Fatal(err)
	}
	sv := vhostState(t, e)
	if !tempNamePattern.MatchString(sv.TempName) {
		t.Fatalf("temporary name = %q", sv.TempName)
	}
	if got := e.run.Commands()[mark:]; !slices.Equal(got, frontOnly) {
		t.Errorf("commands = %q", got)
	}
	front := frontConfig(t, e)
	for _, want := range []string{"<MDomain " + sv.TempName + ">", "ServerName " + sv.TempName, `Header always set X-Robots-Tag "noindex, nofollow, noarchive"`} {
		if !strings.Contains(front, want) {
			t.Errorf("front lacks %q:\n%s", want, front)
		}
	}
	if strings.Contains(front, "shop.example.com") {
		t.Errorf("the front still serves the site's own domains:\n%s", front)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/jail/v00001/shop.example.com")); err != nil {
		t.Errorf("the jail moved off the primary domain: %v", err)
	}
	var list []VhostView
	if err := web.Call(ctx, "vhost.list", owner, "", VhostListArgs{}, &list); err != nil || len(list) != 1 || list[0].TempName != sv.TempName || list[0].Primary != "shop.example.com" {
		t.Errorf("vhost.list = %+v, %v", list, err)
	}
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", State: "ok"}, {Name: sv.TempName, State: "renewing"}}, nil
	}
	var st CertStatus
	if err := web.Call(ctx, "cert.status", owner, "", VhostIDArgs{VhostID: "v00001"}, &st); err != nil || st.State != "renewing" {
		t.Errorf("cert.status = %+v, %v; want the temporary name's certificate", st, err)
	}
	var certs []VhostCert
	if err := web.Call(ctx, "cert.summary", owner, "", VhostListArgs{}, &certs); err != nil || len(certs) != 1 || certs[0].Cert.State != "renewing" {
		t.Errorf("cert.summary = %+v, %v; want the temporary name's certificate", certs, err)
	}
	var health []VhostHealth
	if err := web.Call(ctx, "server.health", &api.Actor{UserID: 1, Role: api.RoleAdmin}, "", struct{}{}, &health); err != nil || len(health) != 1 ||
		health[0].TempName != sv.TempName || health[0].Cert.State != "renewing" {
		t.Errorf("server.health = %+v, %v; want the temporary name and its certificate", health, err)
	}
	logPath := filepath.Join(t.TempDir(), "error_log")
	e.host.FrontErrorLog = logPath
	lines := []string{
		"[Mon Nov 30 10:00:00 2026] [md:error] [pid 1] AH10056: processing shop.example.com: DNS problem: NXDOMAIN",
		"[Mon Nov 30 10:00:01 2026] [md:info] [pid 1] " + sv.TempName + ": certificate obtained",
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var log CertLogView
	if err := web.Call(ctx, "cert.log", owner, "", VhostIDArgs{VhostID: "v00001"}, &log); err != nil || !slices.Equal(log.Lines, lines[1:]) {
		t.Errorf("cert.log = %q, %v; want the temporary name's lines", log.Lines, err)
	}
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", State: "ok", NotAfter: e.now.Add(90 * 24 * time.Hour)},
			{Name: sv.TempName, State: "ok", NotAfter: e.now.Add(5 * 24 * time.Hour)}}, nil
	}
	scriptUsage(e, 1, 0)
	if err := ScanUsage(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if kinds := eventKinds(t, e); !slices.Contains(kinds, state.EventCertExpiring) {
		t.Errorf("events = %v; want the temporary name's certificate to warn", kinds)
	}
	if found, err := e.store.VhostByDomain(ctx, sv.TempName); err != nil || found.N != 1 {
		t.Errorf("VhostByDomain(temporary name) = %+v, %v", found, err)
	}

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00001", On: true}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; len(got) != 0 || vhostState(t, e).TempName != sv.TempName {
		t.Errorf("turning on again ran %q and gave %q", got, vhostState(t, e).TempName)
	}

	if err := web.Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00001", On: false}, nil); err != nil {
		t.Fatal(err)
	}
	if got := vhostState(t, e).TempName; got != "" {
		t.Errorf("temporary name after off = %q", got)
	}
	front = frontConfig(t, e)
	if !strings.Contains(front, "<MDomain shop.example.com www.shop.example.com>") || strings.Contains(front, tempDomain) || strings.Contains(front, "X-Robots-Tag") {
		t.Errorf("front after off:\n%s", front)
	}
}

// A front Apache that refuses the new config leaves the site as it was.
func TestTempNameRollsBack(t *testing.T) {
	ctx := context.Background()
	e, owner := tempEnv(t)
	before := frontConfig(t, e)
	e.run.On(apachectl, "configtest").Fail("syntax error").Times(1)
	wantCode(t, e.client(webUID).Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00001", On: true}, nil), api.CodeApplyFailed)
	if got := vhostState(t, e).TempName; got != "" {
		t.Errorf("temporary name kept after a failed apply: %q", got)
	}
	if frontConfig(t, e) != before {
		t.Error("the front config was not restored")
	}
}

func TestTempNameRefusals(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	o := state.Owner{ID: owner.OwnerID}
	on := VhostTempNameArgs{VhostID: "v00001", On: true}
	wantCode(t, web.Call(ctx, "vhost.tempname.set", owner, "", on, nil), api.CodeConflict)

	admin := adminSession(t, e, web)
	if err := web.Call(ctx, "tempdomain.set", admin, "", TempDomainArgs{Domain: tempDomain}, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "tempdomain.set", owner, "", TempDomainArgs{Domain: "other.example.net"}, nil), api.CodeForbidden)

	chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	if err := web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "vhost.tempname.set", owner, "", on, nil), api.CodeConflict)
	if err := web.Call(ctx, "cert.acme", owner, "", VhostIDArgs{VhostID: "v00001"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "vhost.tempname.set", owner, "", on, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, nil), api.CodeConflict)
	wantCode(t, web.Call(ctx, "tempdomain.set", admin, "", TempDomainArgs{Domain: ""}, nil), api.CodeConflict)

	if v := runJob(t, web, "vhost.create", owner, redirectArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("redirect: %+v", v)
	}
	wantCode(t, web.Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00002", On: true}, nil), api.CodeConflict)

	sync := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: o.ID, Primary: 7, Users: []OwnerUserState{{ID: 7}, {ID: 8}}}}}
	if err := web.Call(ctx, "owner.users.sync", nil, "", sync, nil); err != nil {
		t.Fatal(err)
	}
	collab := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.ID}
	wantCode(t, web.Call(ctx, "vhost.tempname.set", collab, "", VhostTempNameArgs{VhostID: "v00001", On: false}, nil), api.CodeForbidden)
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "vhost.tempname.set", stranger, "", VhostTempNameArgs{VhostID: "v00001", On: false}, nil), api.CodeNotFound)
}

// No vhost, alias, import or phpMyAdmin may take the temporary domain or a name below it, and the
// temporary domain may not hold one they already use.
func TestTempDomainIsReserved(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	e.host.PanelHost = "panel.example.com"
	admin := adminSession(t, e, web)
	set := func(d string) error {
		return web.Call(ctx, "tempdomain.set", admin, "", TempDomainArgs{Domain: d}, nil)
	}
	wantCode(t, set("panel.example.com"), api.CodeInvalidArgument)
	wantCode(t, set("example.com"), api.CodeInvalidArgument)
	wantCode(t, set("not a domain"), api.CodeInvalidArgument)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	wantCode(t, set("shop.example.com"), api.CodeConflict)
	if err := e.store.SetPMASite(ctx, false, "db.pma.example.org", "panel.example.com", ""); err != nil {
		t.Fatal(err)
	}
	wantCode(t, set("pma.example.org"), api.CodeConflict)
	if err := set(tempDomain); err != nil {
		t.Fatal(err)
	}

	for _, args := range []VhostCreateArgs{
		{OwnerID: o.ID, PrimaryDomain: tempDomain, PHPVersion: "8.3"},
		{OwnerID: o.ID, PrimaryDomain: "abc.STAGING.example.net", PHPVersion: "8.3"},
		{OwnerID: o.ID, PrimaryDomain: "blog.example.com", Aliases: []string{"x.staging.example.net"}, PHPVersion: "8.3"},
		{OwnerID: o.ID, PrimaryDomain: "y.staging.example.net", Redirect: &RedirectArgs{URL: "https://new.example.com/", Code: 301}},
	} {
		wantJobError(t, runJob(t, web, "vhost.create", owner, args), api.CodeInvalidArgument)
	}
	wantJobError(t, runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: "v00001", Aliases: []string{"z.staging.example.net"}}), api.CodeInvalidArgument)
	err := checkImport(ctx, e.store, e.host, multiSiteLimits(), transfer.Manifest{VhostID: "v00099", VhostN: 99},
		state.VhostSettings{ID: "v00099", N: 99, Primary: "w.staging.example.net"})
	if a := api.AsError(err); a == nil || a.Code != api.CodeInvalidArgument {
		t.Errorf("importing a vhost under the temporary domain = %v", err)
	}
	if v := runJob(t, web, "vhost.create", owner, VhostCreateArgs{OwnerID: o.ID, PrimaryDomain: "stagingexample.net", PHPVersion: "8.3"}); v.Status != state.JobSucceeded {
		t.Errorf("a domain that only ends with the same letters was refused: %+v", v)
	}
}

func TestTempNameSurvivesReconcile(t *testing.T) {
	ctx := context.Background()
	e, owner := tempEnv(t)
	if err := e.client(webUID).Call(ctx, "vhost.tempname.set", owner, "", VhostTempNameArgs{VhostID: "v00001", On: true}, nil); err != nil {
		t.Fatal(err)
	}
	name := vhostState(t, e).TempName
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil || len(res.Errors) != 0 {
		t.Fatalf("reconcile.run = %+v, %v", res, err)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "ServerName "+name) || strings.Contains(front, "ServerName shop.example.com") {
		t.Errorf("reconciled front:\n%s", front)
	}
}

func TestPMAHostnameOutsideTheTempDomain(t *testing.T) {
	ctx := context.Background()
	e, web, admin, _ := pmaEnv(t)
	if err := web.Call(ctx, "tempdomain.set", admin, "", TempDomainArgs{Domain: "panel.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeInvalidArgument)
	if p, err := e.store.GetPMA(ctx); err != nil || p.Hostname != "" {
		t.Errorf("pma = %+v, %v", p, err)
	}
}
