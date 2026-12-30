package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
)

func TestOnlyAnAdminSwitchesASitesMail(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	on := VhostMailArgs{VhostID: "v00001", Enabled: true}
	wantCode(t, web.Call(ctx, "vhost.mail.set", owner, "", on, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	if err := web.Call(ctx, "vhost.mail.set", admin, "", on, nil); err != nil {
		t.Fatal(err)
	}
	var d VhostDetail
	if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil || !d.MailEnabled {
		t.Errorf("after switching on: mail_enabled = %v, %v", d.MailEnabled, err)
	}
	if err := web.Call(ctx, "vhost.mail.set", admin, "", VhostMailArgs{VhostID: "v00001"}, nil); err != nil {
		t.Fatal(err)
	}
	if sv, err := e.store.GetVhost(ctx, 1); err != nil || sv.MailEnabled {
		t.Errorf("after switching off: %v, %v", sv.MailEnabled, err)
	}
	entries, err := e.store.ListAudit(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, en := range entries {
		if en.Op == "vhost.mail.set" && en.Result == "ok" {
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("audit has %d successful switches, want 2", seen)
	}
}

func TestOnlyAnAdminBlocksASitesDirectMail(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	block := VhostDirectMailArgs{VhostID: "v00001", Blocked: true}
	wantCode(t, web.Call(ctx, "vhost.mail.direct.set", owner, "", block, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	check := func(step string, blocked bool) {
		t.Helper()
		var d VhostDetail
		if err := web.Call(ctx, "vhost.get", owner, "", VhostIDArgs{VhostID: "v00001"}, &d); err != nil || d.DirectMailBlocked != blocked {
			t.Errorf("%s: direct_mail_blocked = %v, %v; want %v", step, d.DirectMailBlocked, err, blocked)
		}
		rules, _ := os.ReadFile(filepath.Join(e.root, render.NFTablesPath))
		if got := strings.Contains(string(rules), "meta skuid { 1000000001 } tcp dport { 465, 587 } jump"); got != blocked {
			t.Errorf("%s: the firewall refuses the site: %v, want %v", step, got, blocked)
		}
	}
	reload := "/usr/bin/systemctl reload-or-restart paddock-nft.service"
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "vhost.mail.direct.set", admin, "", block, nil); err != nil {
		t.Fatal(err)
	}
	check("blocked", true)
	if calls := e.run.Calls()[mark:]; len(calls) == 0 || strings.Join(calls[len(calls)-1].Argv, " ") != reload {
		t.Error("the rules were not loaded")
	}

	e.run.On("/usr/sbin/nft", "-c").Fail("syntax error").Times(1)
	if err := web.Call(ctx, "vhost.mail.direct.set", admin, "", VhostDirectMailArgs{VhostID: "v00001"}, nil); err == nil {
		t.Error("rules that fail their check raised no error")
	}
	check("after a failed change", true)
	if err := web.Call(ctx, "vhost.mail.direct.set", admin, "", VhostDirectMailArgs{VhostID: "v00001"}, nil); err != nil {
		t.Fatal(err)
	}
	check("allowed again", false)
}

func TestExternalMailFollowsTheBlockAndTheServerSetting(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	for _, tt := range []struct{ blocked, server, want bool }{
		{false, true, true}, {true, true, false}, {false, false, false}, {true, false, false},
	} {
		if err := e.store.SetVhostDirectMailBlocked(ctx, 1, tt.blocked); err != nil {
			t.Fatal(err)
		}
		if err := e.store.SetSitesMailPorts(ctx, tt.server); err != nil {
			t.Fatal(err)
		}
		var list []VhostView
		if err := web.Call(ctx, "vhost.list", owner, "", VhostListArgs{}, &list); err != nil || len(list) != 1 || list[0].ExternalMail != tt.want {
			t.Errorf("%+v: vhost.list = %+v, %v", tt, list, err)
		}
		var health []VhostHealth
		if err := web.Call(ctx, "server.health", admin, "", struct{}{}, &health); err != nil || len(health) != 1 || health[0].ExternalMail != tt.want {
			t.Errorf("%+v: server.health = %+v, %v", tt, health, err)
		}
	}
}

func TestARedirectHasNoMailSwitch(t *testing.T) {
	ctx := context.Background()
	e, web, _, _, _ := redirectVhost(t)
	admin := adminSession(t, e, web)
	wantCode(t, web.Call(ctx, "vhost.mail.set", admin, "", VhostMailArgs{VhostID: "v00001", Enabled: true}, nil), api.CodeConflict)
	wantCode(t, web.Call(ctx, "vhost.mail.direct.set", admin, "", VhostDirectMailArgs{VhostID: "v00001", Blocked: true}, nil), api.CodeConflict)
}

func TestOwnerMailLimitsThroughTheAgent(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	admin := adminSession(t, e, web)
	set := OwnerLimitsArgs{OwnerID: o.ID, Limits: LimitsArgs{MaxMailPerHour: ptr(20), MaxMailPerDay: ptr(0)}}
	if err := web.Call(ctx, "owner.limits.set", admin, "", set, nil); err != nil {
		t.Fatal(err)
	}
	if l, err := e.store.GetLimits(ctx, o.ID); err != nil || l.MaxMailPerHour != 20 || l.MaxMailPerDay != 0 {
		t.Errorf("stored = %+v, %v", l, err)
	}
	var view OwnerView
	if err := web.Call(ctx, "owner.get", owner, "", OwnerIDArgs{OwnerID: o.ID}, &view); err != nil || view.Limits.MaxMailPerHour != 20 {
		t.Errorf("owner.get limits = %+v, %v", view.Limits, err)
	}
	for _, bad := range []LimitsArgs{{MaxMailPerHour: ptr(-1)}, {MaxMailPerDay: ptr(maxCount + 1)}} {
		wantCode(t, web.Call(ctx, "owner.limits.set", admin, "", OwnerLimitsArgs{OwnerID: o.ID, Limits: bad}, nil), api.CodeInvalidArgument)
	}
}
