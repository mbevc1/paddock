package ops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/state"
)

// mailGroup returns a group the test may give its files other than the one they get anyway:
// any group as root, else one of the test user's other groups, else its own.
func mailGroup() int {
	if os.Geteuid() == 0 {
		return 4243
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != os.Getegid() {
			return g
		}
	}
	return os.Getegid()
}

// mailConfig reads the gateway configuration the agent wrote; ok is false when there is none.
func mailConfig(t *testing.T, e *env) (mailgw.Config, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, mailgw.ConfigPath))
	if os.IsNotExist(err) {
		return mailgw.Config{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var c mailgw.Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c, true
}

func TestTheAgentWritesTheMailGatewayConfiguration(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	e.host.PanelHost = "panel.example.net"
	gid := mailGroup()
	e.host.MailGID = gid
	e.afterChange = e.host.MailConfigHook(e.store, nil)
	admin := adminSession(t, e, web)
	sv := vhostState(t, e)

	if err := e.host.WriteMailConfig(ctx, e.store); err != nil {
		t.Fatal(err)
	}
	if c, _ := mailConfig(t, e); len(c.Sites) != 1 || c.Sites[0].Enabled {
		t.Errorf("a site whose mail is off may send: %+v", c.Sites)
	}
	if err := web.Call(ctx, "vhost.mail.set", admin, "", VhostMailArgs{VhostID: "v00001", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	c, ok := mailConfig(t, e)
	if !ok {
		t.Fatal("no configuration written")
	}
	want := mailgw.Site{UID: uint32(sv.UID), ID: "v00001", OwnerID: sv.OwnerID, Enabled: true,
		Domains: []string{"shop.example.com", "www.shop.example.com"}}
	if len(c.Sites) != 1 || c.Sites[0].ID != want.ID || c.Sites[0].UID != want.UID || c.Sites[0].OwnerID != want.OwnerID ||
		!c.Sites[0].Enabled || !slices.Equal(c.Sites[0].Domains, want.Domains) {
		t.Errorf("sites = %+v, want %+v", c.Sites, want)
	}
	if c.Relay != nil {
		t.Errorf("relay = %+v with none set", c.Relay)
	}
	if got := c.Owner(sv.OwnerID); got.PerHour != 100 || got.PerDay != 500 {
		t.Errorf("owner limits = %+v", got)
	}
	if c.Limits.MaxBytes != mailMaxBytes || c.Limits.MaxRecipients != mailMaxRecipients ||
		c.MaxQueued != mailMaxQueued || c.RetentionDays != mailRetentionDays {
		t.Errorf("limits = %+v, max queued %d, retention %d", c.Limits, c.MaxQueued, c.RetentionDays)
	}
	fi, err := os.Stat(filepath.Join(e.root, mailgw.ConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 || int(fi.Sys().(*syscall.Stat_t).Gid) != gid {
		t.Errorf("mode %v, group %d; want 0640 and %d", fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Gid, gid)
	}

	relay := MailRelayArgs{Host: "smtp.example.net", Port: 587, TLS: "starttls", Username: "paddock", Password: "s3cret", From: "panel@example.net"}
	if err := web.Call(ctx, "mail.relay.set", admin, "", relay, nil); err != nil {
		t.Fatal(err)
	}
	c, _ = mailConfig(t, e)
	if c.Relay == nil || c.Relay.Host != "smtp.example.net" || c.Relay.Password != "s3cret" || c.Relay.HeloName != "panel.example.net" {
		t.Errorf("relay = %+v", c.Relay)
	}

	denyLocked(e)
	if err := web.Call(ctx, "owner.disable", admin, "", OwnerIDArgs{OwnerID: sv.OwnerID}, nil); err != nil {
		t.Fatal(err)
	}
	if c, _ = mailConfig(t, e); len(c.Sites) != 1 || c.Sites[0].Enabled {
		t.Errorf("a disabled owner's site may send: %+v", c.Sites)
	}
	if err := web.Call(ctx, "owner.enable", admin, "", OwnerIDArgs{OwnerID: sv.OwnerID}, nil); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "vhost.suspend", admin, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatalf("suspend: %+v", v)
	}
	if c, _ = mailConfig(t, e); len(c.Sites) != 1 || c.Sites[0].Enabled {
		t.Errorf("a suspended site may send: %+v", c.Sites)
	}
}

func TestNoMailGatewayConfigurationWithoutItsGroup(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	e.afterChange = e.host.MailConfigHook(e.store, nil)
	admin := adminSession(t, e, web)
	if err := web.Call(ctx, "vhost.mail.set", admin, "", VhostMailArgs{VhostID: "v00001", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := mailConfig(t, e); ok {
		t.Error("configuration written with no paddock-mail group")
	}
}

func TestARedirectIsNoMailSite(t *testing.T) {
	ctx := context.Background()
	e, _, _, _, _ := redirectVhost(t)
	e.host.MailGID = mailGroup()
	if err := e.host.WriteMailConfig(ctx, e.store); err != nil {
		t.Fatal(err)
	}
	if c, ok := mailConfig(t, e); !ok || len(c.Sites) != 0 {
		t.Errorf("sites = %+v, written %v", c.Sites, ok)
	}
}
