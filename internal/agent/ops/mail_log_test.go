package ops

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
)

// mailGateway serves a gateway on a temporary socket, with one message queued for the site.
func mailGateway(t *testing.T, e *env, site mailgw.Site) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	store, err := mailgw.OpenStore(ctx, filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	limits := mailgw.Limits{MaxBytes: 1 << 20, MaxRecipients: 5}
	m, err := mailgw.Prepare(site, nil, []byte("From: a@shop.example.com\nTo: x@example.org\n\nhello\n"), limits, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Enqueue(ctx, site, m, e.now); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "gateway.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	g := &mailgw.Gateway{Store: store, Config: func() mailgw.Config { return mailgw.Config{Sites: []mailgw.Site{site}, Limits: limits} }, Now: time.Now}
	s := &mailgw.Server{Gateway: g, PeerUID: func(*net.UnixConn) (uint32, error) { return 0, nil }}
	go func() { _ = s.Serve(ctx, ln) }()
	return socket
}

func TestOwnersReadTheirSitesMailLog(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	sv := vhostState(t, e)
	site := mailgw.Site{UID: uint32(sv.UID), ID: sv.ID, OwnerID: sv.OwnerID, Enabled: true, Domains: []string{"shop.example.com"}}
	e.host.MailSocket = mailGateway(t, e, site)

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
