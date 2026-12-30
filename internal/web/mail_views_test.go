package web

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
)

func TestAdminDashboardMailTile(t *testing.T) {
	h, b := adminOverviewHarness(t)
	ok := h.now.Add(-time.Minute)
	v := ops.MailSummaryView{RelaySet: true, Relay: mailgw.RelayState{OKAt: ok}, Sent: 12, Queued: 3}
	h.agent.on("mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) { return v, nil })
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<a class="tile wide" href="/admin/settings"><span class="tile-label">Mail</span>`,
		`<span class="tile-text">12 sent, 0 failed in 24 hours</span>`, `<span class="tile-text">3 waiting</span>`)

	v.Held = 1
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<a class="tile wide warn" href="/admin/settings">`)
	v.Relay = mailgw.RelayState{Error: "relay refused the login: 535 5.7.8", ErrorAt: ok.Add(-time.Minute), OKAt: ok}
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, "relay failing") {
		t.Error("a relay that worked since its last failure is shown as failing")
	}

	v.Failed, v.Held = 2, 1
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<a class="tile wide warn" href="/admin/settings">`,
		`<span class="tile-text">12 sent, 2 failed in 24 hours</span>`, `<span class="tile-text">3 waiting, 1 held by owner limits</span>`)

	v.Relay = mailgw.RelayState{Error: "relay refused the login: 535 5.7.8", ErrorAt: h.now, OKAt: ok}
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<a class="tile wide alert" href="/admin/settings">`,
		`<span class="badge failed" title="relay refused the login: 535 5.7.8">relay failing</span>`)

	v = ops.MailSummaryView{}
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<span class="tile-text muted">No relay set</span>`)

	v = ops.MailSummaryView{RelaySet: true, Gateway: "cannot reach the mail gateway: connection refused"}
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<span class="badge failed" title="cannot reach the mail gateway: connection refused">gateway not answering</span>`)
	if strings.Contains(body, "sent, ") {
		t.Error("counts shown with the gateway not answering")
	}

	h.agent.on("mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, errors.New("boom") })
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `<span class="tile-label">Mail</span>`) {
		t.Error("a mail tile is shown although the agent could not report it")
	}
}

func TestStatusPageMailColumn(t *testing.T) {
	h, b := adminOverviewHarness(t)
	later := h.now.Add(60 * 24 * time.Hour)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive, MailEnabled: true, ExternalMail: true},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00003", OwnerID: 4, Primary: "old.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Redirect: true},
		}, nil
	})
	h.agent.on("mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.MailSummaryView{RelaySet: true, Sites: []mailgw.SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 1, Sent: 7, Failed: 2}, {Site: "v00002", OwnerID: 4, Sent: 3}}}, nil
	})
	body := b.do("GET", "/admin/status", nil).Body.String()
	wantBody(t, body, `<th class="wide-only">Mail</th>`,
		`<td class="wide-only"><a class="badge active" href="/vhosts/v00001/mail" title="mail() is on: open the mail log">mail on</a> <a class="badge active" href="/vhosts/v00001/mail?status=sent" title="Sent in the last 24 hours: open sent messages">7 sent</a> <a class="badge failed" href="/vhosts/v00001/mail?status=failed" title="Failed in the last 24 hours: open failed messages">2 failed</a> <a class="badge warn" href="/vhosts/v00001/mail?status=queued" title="Waiting to be sent: open waiting messages">1 waiting</a><br><a class="badge active" href="/vhosts/v00001/mail" title="The site may connect to outside mail services itself: open the mail log">external on</a></td>`,
		`<td class="wide-only"><a class="badge outline" href="/vhosts/v00002#mail" title="mail() is off: open the site's mail setting">mail off</a> <a class="badge active" href="/vhosts/v00002/mail?status=sent" title="Sent in the last 24 hours: open sent messages">3 sent</a><br><a class="badge outline" href="/vhosts/v00002#mail" title="The site cannot connect to outside mail services itself: open its mail setting">external off</a></td>`,
		`Redirect, no units</td><td class="wide-only"></td><td class="wide-only"></td></tr>`)
	if strings.Contains(body, `href="/vhosts/v00003/mail"`) {
		t.Error("a redirect has a mail cell")
	}
}

func TestVhostPageMailCounts(t *testing.T) {
	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com", MailEnabled: true}}, nil
	})
	h.agent.on("vhost.mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return mailgw.SiteSummary{Site: "v00006", OwnerID: 3, Queued: 2, Held: 2, Sent: 9, Failed: 1}, nil
	})
	wantBody(t, owner.do("GET", "/vhosts/v00006", nil).Body.String(),
		`<p>In the last 24 hours: 9 sent, 1 failed. 2 waiting, 2 held by the owner's mail limits.</p>`)
	h.agent.on("vhost.mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, errors.New("down") })
	if strings.Contains(owner.do("GET", "/vhosts/v00006", nil).Body.String(), "In the last 24 hours") {
		t.Error("counts are shown although the agent could not read them")
	}
}

func TestVhostTablesHaveAMailColumn(t *testing.T) {
	list := func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com", MailEnabled: true, ExternalMail: true},
			{ID: "v00002", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "blog.example.com"},
			{ID: "v00003", OwnerID: 3, Status: "active", Primary: "old.example.com", Redirect: &ops.RedirectView{URL: "https://shop.example.com/", Code: 301}},
		}, nil
	}
	var asked []ops.VhostListArgs
	counts := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.VhostListArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		asked = append(asked, a)
		return []mailgw.SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 1, Sent: 7, Failed: 2}, {Site: "v00002", OwnerID: 3, Sent: 3}}, nil
	}
	const (
		header = `<th class="wide-only">Mail</th>`
		on     = `<td class="wide-only"><a class="badge active" href="/vhosts/v00001/mail" title="mail() is on: open the mail log">mail on</a> <a class="badge active" href="/vhosts/v00001/mail?status=sent" title="Sent in the last 24 hours: open sent messages">7 sent</a> <a class="badge failed" href="/vhosts/v00001/mail?status=failed" title="Failed in the last 24 hours: open failed messages">2 failed</a> <a class="badge warn" href="/vhosts/v00001/mail?status=queued" title="Waiting to be sent: open waiting messages">1 waiting</a><br><a class="badge active" href="/vhosts/v00001/mail" title="The site may connect to outside mail services itself: open the mail log">external on</a></td>`
		off    = `<td class="wide-only"><a class="badge outline" href="/vhosts/v00002#mail" title="mail() is off: open the site's mail setting">mail off</a> <a class="badge active" href="/vhosts/v00002/mail?status=sent" title="Sent in the last 24 hours: open sent messages">3 sent</a><br><a class="badge outline" href="/vhosts/v00002#mail" title="The site cannot connect to outside mail services itself: open its mail setting">external off</a></td>`
		none   = `<td class="wide-only"><span class="muted">–</span></td>`
	)

	h, admin := adminOverviewHarness(t)
	h.agent.on("vhost.list", list)
	h.agent.on("vhost.mail.counts", counts)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	for _, path := range []string{"/vhosts", "/admin/owners/3"} {
		wantBody(t, admin.do("GET", path, nil).Body.String(), header, on, off, none)
	}
	if len(asked) != 2 || asked[0] != (ops.VhostListArgs{}) || asked[1] != (ops.VhostListArgs{OwnerID: 3}) {
		t.Errorf("asked the agent for %+v", asked)
	}

	h.agent.on("vhost.mail.counts", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, errors.New("gateway down") })
	body := admin.do("GET", "/vhosts", nil).Body.String()
	wantBody(t, body, `<td class="wide-only"><a class="badge active" href="/vhosts/v00001/mail" title="mail() is on: open the mail log">mail on</a><br><a class="badge active" href="/vhosts/v00001/mail" title="The site may connect to outside mail services itself: open the mail log">external on</a></td>`)
	if strings.Contains(body, " sent</a>") {
		t.Error("counts are shown although the agent could not read them")
	}
	if n := strings.Count(body, `title="mail() is off: open the site's mail setting">mail off</a><br>`); n != 1 {
		t.Errorf("%d sites show mail off, want 1: a redirect sends no mail and shows a dash", n)
	}

	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	wantBody(t, admin.do("GET", "/admin/owners/3", nil).Body.String(), `<td colspan="7" class="muted">No vhosts yet.</td>`)

	h, owner := vhostBrowser(t)
	h.agent.on("vhost.list", list)
	h.agent.on("vhost.mail.counts", counts)
	wantBody(t, owner.do("GET", "/vhosts", nil).Body.String(), header, on, off, none)
}
