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
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive, MailEnabled: true},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00003", OwnerID: 4, Primary: "old.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Redirect: true},
		}, nil
	})
	h.agent.on("mail.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.MailSummaryView{RelaySet: true, Sites: []mailgw.SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 1, Sent: 7, Failed: 2}, {Site: "v00002", OwnerID: 4, Sent: 3}}}, nil
	})
	body := b.do("GET", "/admin/status", nil).Body.String()
	wantBody(t, body, `<th class="wide-only">Mail</th>`,
		`<td class="wide-only"><a href="/vhosts/v00001/mail" title="Mail log">on</a> <small>7 sent</small> <span class="badge failed">2 failed</span> <span class="badge warn">1 waiting</span></td>`,
		`<td class="wide-only"><span class="muted">off</span> <small>3 sent</small></td>`,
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
