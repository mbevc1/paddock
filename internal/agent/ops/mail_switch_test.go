package ops

import (
	"context"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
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

func TestARedirectHasNoMailSwitch(t *testing.T) {
	ctx := context.Background()
	e, web, _, _, _ := redirectVhost(t)
	admin := adminSession(t, e, web)
	wantCode(t, web.Call(ctx, "vhost.mail.set", admin, "", VhostMailArgs{VhostID: "v00001", Enabled: true}, nil), api.CodeConflict)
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
