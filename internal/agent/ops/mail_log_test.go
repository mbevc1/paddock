package ops

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailer"
	"github.com/mbevc1/paddock/internal/mailgw"
)

// gatewayEnv is a mail gateway on a temporary socket, on the test's clock, whose relay
// answers with send.
type gatewayEnv struct {
	store  *mailgw.Store
	g      *mailgw.Gateway
	cfg    mailgw.Config
	site   mailgw.Site
	send   error
	socket string
}

func newGatewayEnv(t *testing.T, e *env, site mailgw.Site) *gatewayEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	store, err := mailgw.OpenStore(ctx, filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	gw := &gatewayEnv{store: store, site: site, socket: filepath.Join(t.TempDir(), "gateway.sock"), cfg: mailgw.Config{
		Relay:  &mailgw.Relay{Host: "smtp.example.net", Port: 587, TLS: "starttls"},
		Sites:  []mailgw.Site{site},
		Owners: []mailgw.Owner{{ID: site.OwnerID, PerHour: 100, PerDay: 500}},
		Limits: mailgw.Limits{MaxBytes: 1 << 20, MaxRecipients: 5},
	}}
	gw.g = &mailgw.Gateway{Store: store, Config: func() mailgw.Config { return gw.cfg }, Now: func() time.Time { return e.now },
		Send: func(context.Context, mailer.Relay, string, []string, []byte) error { return gw.send }}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: gw.socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	s := &mailgw.Server{Gateway: gw.g, PeerUID: func(*net.UnixConn) (uint32, error) { return 0, nil }}
	go func() { _ = s.Serve(ctx, ln) }()
	e.host.MailSocket = gw.socket
	return gw
}

// queue queues n messages from the site, due now.
func (gw *gatewayEnv) queue(t *testing.T, e *env, n int) {
	t.Helper()
	for range n {
		m, err := mailgw.Prepare(gw.site, nil, []byte("From: a@shop.example.com\nTo: x@example.org\n\nhello\n"), gw.cfg.Limits, e.now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gw.store.Enqueue(context.Background(), gw.site, m, e.now); err != nil {
			t.Fatal(err)
		}
	}
}

func (gw *gatewayEnv) deliver(t *testing.T) {
	t.Helper()
	if err := gw.g.Deliver(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func siteOf(t *testing.T, e *env) mailgw.Site {
	t.Helper()
	sv := vhostState(t, e)
	return mailgw.Site{UID: uint32(sv.UID), ID: sv.ID, OwnerID: sv.OwnerID, Enabled: true, Domains: []string{"shop.example.com"}}
}

func TestOwnersReadTheirSitesMailLog(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	newGatewayEnv(t, e, siteOf(t, e)).queue(t, e, 1)

	var page mailgw.LogPage
	if err := web.Call(ctx, "vhost.mail.log", owner, "", VhostMailLogArgs{VhostID: "v00001"}, &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].Recipients[0] != "x@example.org" || page.Entries[0].Status != "queued" {
		t.Errorf("log = %+v", page)
	}
	if err := web.Call(ctx, "vhost.mail.log", owner, "", VhostMailLogArgs{VhostID: "v00001", Status: "sent"}, &page); err != nil || page.Total != 0 {
		t.Errorf("sent only = %+v, %v", page, err)
	}
	for _, bad := range []VhostMailLogArgs{{VhostID: "v00001", Status: "bounced"}, {VhostID: "v00001", Offset: -1}, {VhostID: "v00001", Limit: 201}} {
		wantCode(t, web.Call(ctx, "vhost.mail.log", owner, "", bad, nil), api.CodeInvalidArgument)
	}
	stranger := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	if err := web.Call(ctx, "vhost.mail.log", stranger, "", VhostMailLogArgs{VhostID: "v00001"}, &page); err == nil {
		t.Error("another owner read the site's mail log")
	}

	e.host.MailSocket = filepath.Join(t.TempDir(), "missing.sock")
	wantCode(t, web.Call(ctx, "vhost.mail.log", owner, "", VhostMailLogArgs{VhostID: "v00001"}, nil), api.CodeApplyFailed)
}
