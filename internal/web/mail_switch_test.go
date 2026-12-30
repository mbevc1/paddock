package web

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/web/store"
)

func TestVhostMailSwitch(t *testing.T) {
	mailOn := false
	detail := func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com", MailEnabled: mailOn},
			Databases: []string{}, DBUsers: []ops.DBUserView{}}, nil
	}
	var asked []ops.VhostMailArgs
	record := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.VhostMailArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		asked = append(asked, a)
		return ops.VhostResult{VhostID: a.VhostID}, nil
	}

	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.mail.set", record)
	body := owner.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `<h3 id="mail">Mail</h3>`, `PHP's <code>mail()</code> is off for this site; an admin turns it on.`)
	if strings.Contains(body, `action="/vhosts/v00006/mail"`) {
		t.Error("an owner is offered the mail switch")
	}
	mailOn = true
	wantBody(t, owner.do("GET", "/vhosts/v00006", nil).Body.String(),
		`PHP's <code>mail()</code> sends through the server's mail relay, from addresses at this site's domains, within the owner's hourly and daily limits.`)
	owner.do("POST", "/vhosts/v00006/mail", url.Values{"mail": {"off"}})
	if len(asked) != 0 {
		t.Fatalf("an owner's request reached the agent: %+v", asked)
	}

	mailOn = false
	h, admin := adminOverviewHarness(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.mail.set", record)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	relay := ops.MailRelayView{}
	h.agent.on("mail.relay.get", func(*api.Actor, string, json.RawMessage) (any, error) { return relay, nil })
	body = admin.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `<div class="buttons"><a class="button secondary small" href="/vhosts/v00006/mail">Mail log</a>
  <form method="post" action="/vhosts/v00006/mail" class="inline"`, `name="mail" value="on" class="secondary small">Turn on</button>`,
		`No mail relay is set, so messages wait until one is set on the <a href="/admin/settings">Settings page</a>.`)
	relay.Host = "smtp.example.net"
	if strings.Contains(admin.do("GET", "/vhosts/v00006", nil).Body.String(), "No mail relay is set") {
		t.Error("the page says no relay is set while one is")
	}
	mailOn = true
	wantBody(t, admin.do("GET", "/vhosts/v00006", nil).Body.String(), `name="mail" value="off" class="secondary danger small">Turn off</button>`)
	for _, form := range []url.Values{{"mail": {"on"}}, {"mail": {"off"}}, {}} {
		if rec := admin.do("POST", "/vhosts/v00006/mail", form); !strings.HasPrefix(rec.Header().Get("Location"), "/vhosts/v00006?flash=") {
			t.Errorf("%v went to %q", form, rec.Header().Get("Location"))
		}
	}
	want := []ops.VhostMailArgs{{VhostID: "v00006", Enabled: true}, {VhostID: "v00006"}, {VhostID: "v00006"}}
	if len(asked) != 3 || asked[0] != want[0] || asked[1] != want[1] || asked[2] != want[2] {
		t.Errorf("the agent got %+v, want %+v", asked, want)
	}

	// Acting as an owner, the admin is held to what the owner may do.
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	wantRedirect(t, admin.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/vhosts/v00006"}}), "/vhosts/v00006?")
	if body := admin.do("GET", "/vhosts/v00006", nil).Body.String(); strings.Contains(body, `action="/vhosts/v00006/mail"`) {
		t.Error("an admin acting as an owner is offered the mail switch")
	}
	wantRedirect(t, admin.do("POST", "/vhosts/v00006/mail", url.Values{"mail": {"off"}}), "/vhosts/v00006?error=")
	if len(asked) != 3 {
		t.Errorf("an admin acting as an owner reached the agent: %+v", asked[3:])
	}
}

func TestVhostDirectMailSwitch(t *testing.T) {
	blocked, external := false, true
	detail := func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com", DirectMailBlocked: blocked, ExternalMail: external && !blocked},
			Databases: []string{}, DBUsers: []ops.DBUserView{}}, nil
	}
	var asked []ops.VhostDirectMailArgs
	record := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.VhostDirectMailArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		asked = append(asked, a)
		return ops.VhostResult{VhostID: a.VhostID}, nil
	}
	const form, refused = `action="/vhosts/v00006/mail/direct"`, "The firewall refuses this site's own connections to outside mail services (ports 465 and 587)"

	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.mail.direct.set", record)
	if body := owner.do("GET", "/vhosts/v00006", nil).Body.String(); strings.Contains(body, form) || strings.Contains(body, refused) {
		t.Error("an owner is offered the switch, or told of a block that is not there")
	}
	const serverOff = "Sites on this server cannot connect to outside mail services themselves"
	if strings.Contains(owner.do("GET", "/vhosts/v00006", nil).Body.String(), serverOff) {
		t.Error("the page says outside mail is off for the server while it is on")
	}
	external = false
	wantBody(t, owner.do("GET", "/vhosts/v00006", nil).Body.String(), serverOff+".</p>")
	external, blocked = true, true
	wantBody(t, owner.do("GET", "/vhosts/v00006", nil).Body.String(), refused+"; an admin blocked them.")
	owner.do("POST", "/vhosts/v00006/mail/direct", url.Values{"direct": {"allow"}})
	if len(asked) != 0 {
		t.Fatalf("an owner's request reached the agent: %+v", asked)
	}

	blocked = false
	h, admin := adminOverviewHarness(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.mail.direct.set", record)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	h.agent.on("mail.relay.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.MailRelayView{}, nil })
	wantBody(t, admin.do("GET", "/vhosts/v00006", nil).Body.String(), form, `name="direct" value="block" class="secondary danger small">Block outside mail</button>`)
	blocked = true
	wantBody(t, admin.do("GET", "/vhosts/v00006", nil).Body.String(), refused+".", `name="direct" value="allow" class="secondary small">Allow outside mail</button>`)
	external, blocked = false, false
	wantBody(t, admin.do("GET", "/vhosts/v00006", nil).Body.String(), serverOff+`; the <a href="/admin/settings">Settings page</a> has the switch.</p>`)
	for _, v := range []string{"block", "allow"} {
		wantRedirect(t, admin.do("POST", "/vhosts/v00006/mail/direct", url.Values{"direct": {v}}), "/vhosts/v00006?flash=")
	}
	wantRedirect(t, admin.do("POST", "/vhosts/v00006/mail/direct", url.Values{}), "/vhosts/v00006?error=")
	if want := []ops.VhostDirectMailArgs{{VhostID: "v00006", Blocked: true}, {VhostID: "v00006"}}; !slices.Equal(asked, want) {
		t.Errorf("the agent got %+v, want %+v", asked, want)
	}

	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	wantRedirect(t, admin.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/vhosts/v00006"}}), "/vhosts/v00006?")
	wantRedirect(t, admin.do("POST", "/vhosts/v00006/mail/direct", url.Values{"direct": {"allow"}}), "/vhosts/v00006?error=")
	if len(asked) != 2 {
		t.Errorf("an admin acting as an owner reached the agent: %+v", asked[2:])
	}
}

func TestMailEventsReachTheRightPeople(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	admin := h.user("root-admin", store.RoleAdmin, 0)
	owner := h.user("alice", store.RoleOwner, 3)
	h.user("bob", store.RoleOwner, 4)
	for kind, want := range map[state.EventKind][]int64{
		state.EventMailRelayFailing: {admin.ID},
		state.EventMailGatewayDown:  {admin.ID},
		state.EventMailLimit:        {owner.ID, admin.ID},
		state.EventMailRefused:      {owner.ID, admin.ID},
		state.EventMailOwnerBlocked: {admin.ID},
	} {
		e := state.Event{Kind: kind}
		if kind == state.EventMailLimit || kind == state.EventMailRefused {
			e.OwnerID = 3
		}
		got, err := h.srv.recipients(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s reaches %v, want %v", kind, got, want)
		}
	}
}
