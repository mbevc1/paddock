package web

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func databaseHarness(t *testing.T, st ops.DBServerStatus, log []string) (*harness, *browser) {
	t.Helper()
	h, b := adminOverviewHarness(t)
	h.agent.on("db.server.status", func(*api.Actor, string, json.RawMessage) (any, error) { return st, nil })
	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		if log == nil {
			return nil, errors.New("journal unreadable")
		}
		return ops.DBServerLog{Lines: log}, nil
	})
	return h, b
}

func TestDatabasePage(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true, UptimeSeconds: 3*86400 + 4*3600,
		DataDir: "/var/lib/mysql", DataBytes: 3 << 30, Avail: 40 << 30, Size: 100 << 30, Connections: 12, MaxConnections: 151,
		MaxUsed: 40, ThreadsRunning: 2, Queries: 2736000, SlowQueries: 3, AbortedConnects: 1, BufferPoolBytes: 128 << 20,
		BufferPoolHit: 99.5, BindAddress: "127.0.0.1", EventScheduler: "OFF",
		Vhosts: []ops.DBVhostLoad{
			{VhostID: "v00001", Primary: "shop.example.com", Owner: "Acme Ltd", Databases: 2, Bytes: 5 << 20, Connections: 3, LongestSeconds: 95},
			{VhostID: "v00002", Primary: "blog.example.org", Owner: "Blue Fox"},
		}}
	_, b := databaseHarness(t, st, []string{"2026-12-04T03:00:00+0000 web2 mariadbd[1]: ready for connections"})
	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body,
		`<a href="/admin/database" aria-current="page">Database</a>`,
		`<a href="/admin/status" aria-current="page">Server</a>`,
		`10.11.10 <span class="badge active">running</span>`,
		`<span class="tile-text">3 d 4 h</span>`,
		`12 of 151<br><span class="muted">at most 40 since start</span>`,
		`128.0 MB<br><span class="muted">99.5 % read from memory</span>`,
		`3.0 GB in vhost databases<br><span class="muted">40.0 GB free of 100.0 GB</span>`,
		`<td>10.0 a second on average since start</td>`,
		`<code>bind-address = 127.0.0.1</code><br>`,
		`<td>2 <span class="muted">5.0 MB</span></td>`,
		`<td>3 <span class="muted">longest 1 min</span></td>`,
		`<td>0</td>`,
		`mariadbd[1]: ready for connections`,
	)
	wantBody(t, body, `data-confirm="Restart MariaDB? Every vhost loses its database connections for a few seconds."`,
		`placeholder="TOTP code" autocomplete="one-time-code" required>`, `value="restart" class="warn">Restart MariaDB</button>`)
	for _, unwanted := range []string{`class="banner"`, "expected 127.0.0.1", "expected OFF", `value="upgrade"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("a healthy server's page has %q", unwanted)
		}
	}
}

func TestDatabasePageWhenStopped(t *testing.T) {
	st := ops.DBServerStatus{Service: ops.UnitInactive, BufferPoolHit: -1, Vhosts: []ops.DBVhostLoad{}}
	_, b := databaseHarness(t, st, nil)
	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body, `value="restart" class="warn">Start MariaDB</button>`, "MariaDB is stopped", `<span class="muted">unknown</span> <span class="badge failed">stopped</span>`,
		"free space unknown", "could not read MariaDB's journal", "No vhosts yet.")
	if strings.Contains(body, "<h2>Load</h2>") {
		t.Error("a stopped server's page shows its load")
	}

	st = ops.DBServerStatus{Service: ops.UnitActive, Reachable: true, UpgradeNeeded: true, BufferPoolHit: -1, BindAddress: "0.0.0.0", EventScheduler: "ON"}
	_, b = databaseHarness(t, st, []string{})
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), `<button type="submit" name="action" value="upgrade">Run mariadb-upgrade</button>`,
		`<span class="badge failed">expected 127.0.0.1</span>`, `<span class="badge failed">expected OFF</span>`,
		"no reads yet", "The journal holds nothing")
}

func TestDatabasePageIsForAdmins(t *testing.T) {
	_, b := vhostBrowser(t)
	if rec := b.do("GET", "/admin/database", nil); rec.Code != 403 && rec.Code != 404 {
		t.Errorf("an owner got the database page: %d", rec.Code)
	}
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/admin/database"`) {
		t.Error("an owner sees the Database tab")
	}
}

func TestDuration(t *testing.T) {
	for secs, want := range map[int64]string{0: "0 s", 59: "59 s", 95: "1 min", 3600 + 120: "1 h 2 min", 2*86400 + 3*3600 + 59: "2 d 3 h"} {
		if got := duration(secs); got != want {
			t.Errorf("duration(%d) = %q, want %q", secs, got, want)
		}
	}
}

func TestDatabaseActions(t *testing.T) {
	h, b := databaseHarness(t, ops.DBServerStatus{Service: ops.UnitActive}, []string{})
	codes := map[string]string{}
	for _, op := range []string{"db.server.restart", "db.server.upgrade"} {
		h.agent.on(op, func(_ *api.Actor, totp string, _ json.RawMessage) (any, error) {
			codes[op] = totp
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, form := range []url.Values{{"action": {"restart"}, "totp": {"123456"}}, {"action": {"upgrade"}}} {
		rec := b.do("POST", "/admin/database", form)
		if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fdatabase" {
			t.Errorf("%s went to %q", form.Get("action"), got)
		}
	}
	if codes["db.server.restart"] != "123456" {
		t.Errorf("the restart did not carry the form's code: %v", codes)
	}
	if _, ok := codes["db.server.upgrade"]; !ok {
		t.Error("upgrade did not call db.server.upgrade")
	}
	if rec := b.do("POST", "/admin/database", url.Values{"action": {"drop"}}); !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("an unknown action = %q", rec.Header().Get("Location"))
	}
}
