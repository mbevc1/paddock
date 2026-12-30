package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
)

func TestVhostMailLogPage(t *testing.T) {
	queued := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)
	done := queued.Add(time.Minute)
	var asked []ops.VhostMailLogArgs
	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com", MailEnabled: true}}, nil
	})
	h.agent.on("vhost.mail.log", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.VhostMailLogArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		asked = append(asked, a)
		return mailgw.LogPage{Total: 60, Entries: []mailgw.LogEntry{
			{ID: 3, QueuedAt: queued, Status: "queued", Sender: "noreply@shop.example.com", Recipients: []string{"a@example.org", "b@example.org"},
				Script: "1000000006:contact.php", Attempts: 2, NextTry: done.Add(5 * time.Minute), Reason: "451 4.3.0 try later"},
			{ID: 2, QueuedAt: queued, Status: "failed", Sender: "noreply@shop.example.com", Recipients: []string{"c@example.org"}, Attempts: 1, DoneAt: &done, Reason: "550 5.1.1 no such user"},
			{ID: 1, QueuedAt: queued, Status: "sent", Sender: "noreply@shop.example.com", Recipients: []string{"d@example.org"}, Attempts: 1, DoneAt: &done},
		}}, nil
	})

	body := owner.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `<a class="button secondary small" href="/vhosts/v00006/mail">Mail log</a>`)

	body = owner.do("GET", "/vhosts/v00006/mail?status=failed&page=2", nil).Body.String()
	wantBody(t, body, `<h1>Mail log</h1>`, `<a href="/vhosts/v00006">shop.example.com</a>`,
		`<option value="failed" selected>Failed</option>`, `<a class="button secondary" href="/vhosts/v00006/mail">Clear</a>`,
		`<td class="wrap">a@example.org<br>b@example.org</td>`, `<small class="muted">contact.php</small>`,
		`<span class="badge warn">waiting</span>`, `451 4.3.0 try later`, `attempt 2, next try`,
		`<span class="badge failed">failed</span>`, `550 5.1.1 no such user`,
		`<span class="badge active">sent</span>`)
	if len(asked) != 1 || asked[0] != (ops.VhostMailLogArgs{VhostID: "v00006", Status: "failed", Offset: 50, Limit: 50}) {
		t.Errorf("asked the agent for %+v", asked)
	}
	asked = nil
	owner.do("GET", "/vhosts/v00006/mail?status=bounced&page=-3", nil)
	if len(asked) != 1 || asked[0] != (ops.VhostMailLogArgs{VhostID: "v00006", Limit: 50}) {
		t.Errorf("an unknown filter reached the agent as %+v", asked)
	}
	if strings.Contains(body, "1000000006") {
		t.Error("the page shows the site user's uid from the script header")
	}
}

func TestVhostMailLogShowsBlockedConnections(t *testing.T) {
	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com", MailEnabled: true}}, nil
	})
	h.agent.on("vhost.mail.log", func(*api.Actor, string, json.RawMessage) (any, error) { return mailgw.LogPage{}, nil })
	blocked := ops.MailBlockedView{Days: 30}
	h.agent.on("vhost.mail.blocked", func(*api.Actor, string, json.RawMessage) (any, error) { return blocked, nil })

	if body := owner.do("GET", "/vhosts/v00006/mail", nil).Body.String(); strings.Contains(body, "Blocked direct connections") {
		t.Error("the section shows with no blocked connections")
	}

	at := time.Date(2026, 12, 19, 13, 47, 10, 0, time.UTC)
	blocked = ops.MailBlockedView{Total: 25, Days: 30, Attempts: []ops.MailBlockedAttempt{{At: at, Address: "142.251.127.27", Port: 25}}}
	body := owner.do("GET", "/vhosts/v00006/mail", nil).Body.String()
	wantBody(t, body, "<h2>Blocked direct connections</h2>", "25 in the last 30 days, the newest 1 below",
		`<td class="nowrap">2026-12-19 13:47 UTC</td><td><code>142.251.127.27</code></td><td>25</td>`)
	if section, table := strings.Index(body, "Blocked direct connections"), strings.Index(body, "<th>Queued</th>"); section < 0 || table < section {
		t.Error("the blocked connections are not above the messages")
	}

	h.agent.on("vhost.mail.blocked", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "state.db busy")
	})
	if rec := owner.do("GET", "/vhosts/v00006/mail", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "Blocked direct connections") {
		t.Errorf("an unreadable list broke the page: %d", rec.Code)
	}
}

func TestVhostMailLogShowsDirectConnections(t *testing.T) {
	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"}}, nil
	})
	h.agent.on("vhost.mail.log", func(*api.Actor, string, json.RawMessage) (any, error) { return mailgw.LogPage{}, nil })
	view := ops.MailDirectView{Ports: []ops.MailDirectPort{}, Days: 30}
	h.agent.on("vhost.mail.direct", func(*api.Actor, string, json.RawMessage) (any, error) { return view, nil })
	const heading = "<h2>Direct connections</h2>"
	page := func() string {
		t.Helper()
		rec := owner.do("GET", "/vhosts/v00006/mail", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("mail log = %d", rec.Code)
		}
		return rec.Body.String()
	}
	if strings.Contains(page(), heading) {
		t.Error("the section shows with no direct connections")
	}
	view.Ports = []ops.MailDirectPort{{Port: 465, Today: 0, Total: 4}, {Port: 587, Today: 12, Total: 340}}
	wantBody(t, page(), heading, "<th>Last 30 days</th>", "<tr><td>465</td><td>0</td><td>4</td></tr>", "<tr><td>587</td><td>12</td><td>340</td></tr>")
	h.agent.on("vhost.mail.direct", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "state.db busy")
	})
	if strings.Contains(page(), heading) {
		t.Error("the section shows counts that could not be read")
	}
}
