package ops

import (
	"context"
	"errors"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailer"
	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/state"
)

func TestMailSummaries(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	gw := newGatewayEnv(t, e, siteOf(t, e))
	gw.queue(t, e, 2)
	gw.deliver(t)
	gw.send = &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}
	gw.queue(t, e, 1)
	gw.deliver(t)
	gw.queue(t, e, 1)

	admin := adminSession(t, e, web)
	var v MailSummaryView
	if err := web.Call(ctx, "mail.summary", admin, "", struct{}{}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Gateway != "" || v.RelaySet || v.Sent != 2 || v.Failed != 1 || v.Queued != 1 || len(v.Sites) != 1 || !v.Relay.OKAt.Equal(e.now) {
		t.Errorf("summary = %+v", v)
	}
	if err := e.store.SetMailRelay(ctx, state.MailRelay{Host: "smtp.example.net", Port: 587, TLS: "starttls", From: "panel@example.net"}); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "mail.summary", admin, "", struct{}{}, &v); err != nil || !v.RelaySet {
		t.Errorf("with a relay set = %+v, %v", v, err)
	}
	wantCode(t, web.Call(ctx, "mail.summary", owner, "", struct{}{}, &v), api.CodeForbidden)

	var site mailgw.SiteSummary
	if err := web.Call(ctx, "vhost.mail.summary", owner, "", VhostIDArgs{VhostID: "v00001"}, &site); err != nil {
		t.Fatal(err)
	}
	if site.Site != "v00001" || site.Sent != 2 || site.Failed != 1 || site.Queued != 1 {
		t.Errorf("site summary = %+v", site)
	}

	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	if err := web.Call(ctx, "mail.summary", admin, "", struct{}{}, &v); err != nil || v.Gateway == "" || v.Sent != 0 {
		t.Errorf("with no gateway = %+v, %v; want the reason and no counts", v, err)
	}
	wantCode(t, web.Call(ctx, "vhost.mail.summary", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeApplyFailed)
}

// mailEvents returns the mail events recorded after id since, and the last event's ID.
func mailEvents(t *testing.T, e *env, since int64) ([]state.Event, int64) {
	t.Helper()
	all, err := e.store.ListEvents(context.Background(), since, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []state.Event
	for _, ev := range all {
		since = ev.ID
		if strings.HasPrefix(string(ev.Kind), "mail_") {
			out = append(out, ev)
		}
	}
	return out, since
}

func wantMailEvents(t *testing.T, e *env, since *int64, kinds ...state.EventKind) []state.Event {
	t.Helper()
	if err := checkMail(context.Background(), e.store, e.host); err != nil {
		t.Fatal(err)
	}
	got, next := mailEvents(t, e, *since)
	*since = next
	if len(got) != len(kinds) {
		t.Fatalf("events %+v, want kinds %v", got, kinds)
	}
	for i, k := range kinds {
		if got[i].Kind != k {
			t.Errorf("event %d is %s, want %s", i, got[i].Kind, k)
		}
	}
	return got
}

func TestMailAlertsAreRaisedOnceUntilTheyClear(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	sv := vhostState(t, e)
	if err := e.store.SetMailRelay(ctx, state.MailRelay{Host: "smtp.example.net", Port: 587, TLS: "starttls", From: "panel@example.net"}); err != nil {
		t.Fatal(err)
	}
	gw := newGatewayEnv(t, e, siteOf(t, e))
	var since int64

	gw.send = errors.Join(mailer.ErrRelay, &textproto.Error{Code: 535, Msg: "5.7.8 credentials invalid"})
	gw.queue(t, e, 1)
	gw.deliver(t)
	got := wantMailEvents(t, e, &since, state.EventMailRelayFailing)
	if got[0].OwnerID != 0 || !strings.Contains(got[0].Message, "535") {
		t.Errorf("relay event = %+v", got[0])
	}
	wantMailEvents(t, e, &since)
	gw.send = nil
	e.now = e.now.Add(2 * time.Minute)
	gw.deliver(t)
	wantMailEvents(t, e, &since, state.EventMailRelayOK)
	wantMailEvents(t, e, &since)

	gw.cfg.Owners[0].PerHour = 1
	gw.queue(t, e, 1)
	gw.deliver(t)
	got = wantMailEvents(t, e, &since, state.EventMailLimit)
	if got[0].OwnerID != sv.OwnerID || got[0].Message != "1 message from your sites waits: the owner's mail limit is reached" {
		t.Errorf("limit event = %+v", got[0])
	}
	wantMailEvents(t, e, &since)
	gw.cfg.Owners[0].PerHour = 100
	e.now = e.now.Add(10 * time.Minute)
	gw.deliver(t)
	wantMailEvents(t, e, &since)
	if a, err := e.store.MailAlerts(ctx); err != nil || len(a.Owners) != 0 {
		t.Errorf("the limit alert did not clear: %+v, %v", a, err)
	}

	gw.send = &textproto.Error{Code: 550, Msg: "5.7.1 spam"}
	gw.queue(t, e, mailBurstFailed)
	gw.deliver(t)
	got = wantMailEvents(t, e, &since, state.EventMailRefused)
	if got[0].OwnerID != sv.OwnerID || got[0].VhostN != sv.N || !strings.Contains(got[0].Message, "10 messages from shop.example.com were refused") {
		t.Errorf("burst event = %+v", got[0])
	}
	wantMailEvents(t, e, &since)
	e.now = e.now.Add(2 * mailBurstWindow)
	wantMailEvents(t, e, &since)
	if a, err := e.store.MailAlerts(ctx); err != nil || len(a.Sites) != 0 {
		t.Errorf("the burst alert did not clear: %+v, %v", a, err)
	}

	socket := e.host.MailSocket
	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	wantMailEvents(t, e, &since)
	e.now = e.now.Add(mailGatewayGrace)
	got = wantMailEvents(t, e, &since, state.EventMailGatewayDown)
	if got[0].OwnerID != 0 {
		t.Errorf("gateway event = %+v", got[0])
	}
	wantMailEvents(t, e, &since)
	e.host.MailSocket = socket
	wantMailEvents(t, e, &since, state.EventMailGatewayUp)
}

func TestARestartedGatewayKeepsTheRelayAlert(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	if err := e.store.SetMailRelay(ctx, state.MailRelay{Host: "smtp.example.net", Port: 587, TLS: "starttls", From: "panel@example.net"}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetMailAlerts(ctx, state.MailAlerts{Relay: true}); err != nil {
		t.Fatal(err)
	}
	newGatewayEnv(t, e, siteOf(t, e))
	var since int64
	wantMailEvents(t, e, &since)
	if a, err := e.store.MailAlerts(ctx); err != nil || !a.Relay {
		t.Errorf("a gateway that has not tried the relay cleared its alert: %+v, %v", a, err)
	}

	if err := e.store.SetMailAlerts(ctx, state.MailAlerts{Relay: true, Owners: []int64{3}, Sites: []string{"v00001"}}); err != nil {
		t.Fatal(err)
	}
	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	down := e.now
	wantMailEvents(t, e, &since)
	e.now = e.now.Add(mailGatewayGrace)
	wantMailEvents(t, e, &since, state.EventMailGatewayDown)
	want := state.MailAlerts{Relay: true, Gateway: true, GatewayDownSince: down, Owners: []int64{3}, Sites: []string{"v00001"}}
	if a, err := e.store.MailAlerts(ctx); err != nil || !a.Equal(want) {
		t.Errorf("with the gateway down, alerts = %+v, %v; want the others kept, %+v", a, err, want)
	}
}

func TestMailCountsAreScopedLikeTheVhostList(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	sv := vhostState(t, e)
	gw := newGatewayEnv(t, e, siteOf(t, e))
	gw.queue(t, e, 2)
	gw.deliver(t)
	admin := adminSession(t, e, web)
	counts := func(a *api.Actor, args VhostListArgs) []mailgw.SiteSummary {
		t.Helper()
		var out []mailgw.SiteSummary
		if err := web.Call(ctx, "vhost.mail.counts", a, "", args, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := counts(owner, VhostListArgs{}); len(got) != 1 || got[0].Site != "v00001" || got[0].Sent != 2 {
		t.Errorf("owner = %+v", got)
	}
	if got := counts(admin, VhostListArgs{}); len(got) != 1 {
		t.Errorf("admin = %+v", got)
	}
	if got := counts(admin, VhostListArgs{OwnerID: sv.OwnerID + 1}); len(got) != 0 {
		t.Errorf("admin asking for another owner = %+v", got)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: sv.OwnerID + 1}
	if got := counts(stranger, VhostListArgs{OwnerID: sv.OwnerID}); len(got) != 0 {
		t.Errorf("another owner = %+v", got)
	}

	sync := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: sv.OwnerID, Primary: 7, Users: []OwnerUserState{{ID: 7}, {ID: 8}}}}}
	if err := web.Call(ctx, "owner.users.sync", nil, "", sync, nil); err != nil {
		t.Fatal(err)
	}
	bob := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: sv.OwnerID}
	if got := counts(bob, VhostListArgs{}); len(got) != 0 {
		t.Errorf("a collaborator granted nothing = %+v", got)
	}
	grant := OwnerUserGrantsArgs{OwnerUserArgs: OwnerUserArgs{OwnerID: sv.OwnerID, UserID: 8, Username: "bob"}, VhostIDs: []string{"v00001"}}
	if err := web.Call(ctx, "owner.user.grants.set", admin, "", grant, nil); err != nil {
		t.Fatal(err)
	}
	if got := counts(bob, VhostListArgs{}); len(got) != 1 {
		t.Errorf("a collaborator granted the site = %+v", got)
	}

	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	wantCode(t, web.Call(ctx, "vhost.mail.counts", owner, "", VhostListArgs{}, nil), api.CodeApplyFailed)
}

func TestAGatewayRestartRaisesNoAlert(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	socket := newGatewayEnv(t, e, siteOf(t, e)).socket
	var since int64
	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	wantMailEvents(t, e, &since)
	e.now = e.now.Add(mailGatewayGrace - time.Second)
	wantMailEvents(t, e, &since)
	e.host.MailSocket = socket
	wantMailEvents(t, e, &since)
	if a, err := e.store.MailAlerts(ctx); err != nil || !a.Equal(state.MailAlerts{}) {
		t.Errorf("after a short outage, alerts = %+v, %v; want none", a, err)
	}
}
