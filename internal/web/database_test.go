package web

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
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
	_, b := databaseHarness(t, st, []string{"2026-12-04T03:00:00+0000 host mariadbd[1]: ready for connections"})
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
		`<th>Databases (size)</th>`, `<td>2 <span class="muted">(5.0 MB)</span></td>`,
		`<td>3 <span class="muted">longest 1 min</span></td>`,
		`<td>0</td>`,
		`mariadbd[1]: ready for connections`,
		`<a href="/vhosts/v00001?tab=databases">shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`,
	)
	wantBody(t, body, `data-confirm="Restart MariaDB? Every vhost loses its database connections for a few seconds."`,
		`value="restart" class="warn">Restart MariaDB</button>`)
	if strings.Contains(body, `name="totp"`) {
		t.Error("the page asks for a TOTP code while the admin window is open")
	}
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

func settingsView() ops.DBSettingsView {
	return ops.DBSettingsView{RAMBytes: 8 << 30, SuggestedBufferPool: 2 << 30, OwnerConnections: 160, Owner: "Acme Ltd",
		Settings: []ops.DBSettingView{
			{Name: "innodb_buffer_pool_size", Kind: "bytes", Current: "134217728", Saved: "268435456", Default: "134217728", Min: 128 << 20, Max: 6 << 30, Step: 128 << 20},
			{Name: "max_connections", Kind: "count", Current: "151", Default: "151", Min: 50, Max: 5000, Step: 1},
			{Name: "slow_query_log", Kind: "switch", Current: "OFF", Default: "OFF"},
			{Name: "long_query_time", Kind: "decimal", Current: "10", Default: "10", Min: 0.1, Max: 60},
		}}
}

func TestDatabaseSettings(t *testing.T) {
	h, b := databaseHarness(t, ops.DBServerStatus{Service: ops.UnitActive, Reachable: true, MaxConnections: 151}, []string{})
	h.agent.on("db.server.settings", func(*api.Actor, string, json.RawMessage) (any, error) { return settingsView(), nil })
	var asked []string
	h.agent.on("db.server.set", func(_ *api.Actor, totp string, raw json.RawMessage) (any, error) {
		asked = append(asked, string(raw)+" code="+totp)
		return nil, nil
	})
	restartCode := "none"
	h.agent.on("db.server.restart", func(_ *api.Actor, totp string, _ json.RawMessage) (any, error) {
		restartCode = totp
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})
	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body,
		"The DB users of Acme Ltd could hold 160 connections together, as many as MariaDB allows in all (151)",
		"Suggested here: 2.0 GB, a quarter of the server's 8.0 GB",
		`now 128 MB <span class="badge">set here</span></div>`,
		`<input type="hidden" name="was_innodb_buffer_pool_size" value="256">`,
		`name="value_innodb_buffer_pool_size" type="number" aria-label="Buffer pool in MB" value="256" min="128" max="6144" step="128">`,
		`<input type="checkbox" name="default_innodb_buffer_pool_size"> MariaDB's default</label>`,
		`value="151" min="50" max="5000" step="1">`,
		`<option>ON</option><option selected>OFF</option>`,
		`value="10" min="0.1" max="60" step="0.1">`,
		`now 10 s</div>`,
		`<input type="checkbox" name="restart"> Restart MariaDB after saving</label>`,
		`<button type="submit" name="action" value="settings">Save</button>`,
	)
	if strings.Count(body, `name="default_`) != 1 {
		t.Error("MariaDB's default is offered for settings left at MariaDB's value")
	}

	form := url.Values{"action": {"settings"},
		"was_innodb_buffer_pool_size": {"256"}, "value_innodb_buffer_pool_size": {"512"},
		"was_max_connections": {"151"}, "value_max_connections": {"151"},
		"was_slow_query_log": {"OFF"}, "value_slow_query_log": {"ON"},
		"default_long_query_time": {"on"}}
	wantRedirect(t, b.do("POST", "/admin/database", form), "/admin/database")
	want := []string{`{"name":"innodb_buffer_pool_size","value":"536870912"} code=`, `{"name":"slow_query_log","value":"ON"} code=`,
		`{"name":"long_query_time","value":""} code=`}
	if strings.Join(asked, " | ") != strings.Join(want, " | ") || restartCode != "none" {
		t.Errorf("asked %v, restart %q", asked, restartCode)
	}

	asked = nil
	form.Set("restart", "on")
	rec := b.do("POST", "/admin/database", form)
	if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fdatabase" || restartCode != "" || len(asked) != 3 {
		t.Errorf("save and restart went to %q with restart code %q after %v", got, restartCode, asked)
	}

	asked = nil
	rec = b.do("POST", "/admin/database", url.Values{"action": {"settings"}, "value_max_allowed_packet": {"1.5"}})
	if !strings.Contains(rec.Header().Get("Location"), "error=") || len(asked) != 0 {
		t.Errorf("a fractional MB = %q, asked %d", rec.Header().Get("Location"), len(asked))
	}
}

func TestDatabaseSlowLog(t *testing.T) {
	log := ops.DBSlowLog{Enabled: true, File: "/var/lib/mysql/host-slow.log", Bytes: 2048, Entries: []ops.SlowQuery{
		{Time: "241204  3:00:01", User: "v00002_ro", Schema: "v00002_blog", QuerySeconds: 11.5, LockSeconds: 0.25, RowsSent: 10, RowsExamined: 250000,
			Query: "SELECT * FROM posts WHERE body LIKE '<b>%'"},
	}}
	h, b := databaseHarness(t, ops.DBServerStatus{Service: ops.UnitActive, Reachable: true}, []string{})
	h.agent.on("db.server.slowlog", func(*api.Actor, string, json.RawMessage) (any, error) { return log, nil })
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(),
		"The last 1 entries of <code>/var/lib/mysql/host-slow.log</code> (2 KB), newest first.",
		`<td>v00002_ro<br><span class="muted">v00002_blog</span></td>`,
		`11.50 s<br><span class="muted">0.25 s locked</span>`,
		`250000 read`,
		`<td colspan="4" class="wrap"><code>SELECT * FROM posts WHERE body LIKE &#39;&lt;b&gt;%&#39;</code></td>`,
	)

	log = ops.DBSlowLog{Entries: []ops.SlowQuery{}}
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), "The slow query log is off.")
	log.Enabled = true
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), "No slow queries logged yet.")

	_, stopped := databaseHarness(t, ops.DBServerStatus{Service: ops.UnitInactive}, nil)
	if body := stopped.do("GET", "/admin/database", nil).Body.String(); strings.Contains(body, "<h2>Slow queries</h2>") {
		t.Error("a stopped server's page shows the slow log")
	}
}

func TestDatabasePageShowsTheErrorLog(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true}
	h, b := databaseHarness(t, st, []string{})
	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerLog{Lines: []string{}, ErrorLogFile: "/var/log/mariadb/mariadb.log", ErrorLogRead: true,
			ErrorLog: []string{"2026-12-08 18:09:19 0 [Note] Server socket created on IP: '127.0.0.1'.", "2026-12-08 18:09:20 0 [Note] mariadbd: ready for connections."}}, nil
	})
	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body, "The last 2 lines of <code>/var/log/mariadb/mariadb.log</code>.",
		"2026-12-08 18:09:20 0 [Note] mariadbd: ready for connections.", "Server socket created on IP: &#39;127.0.0.1&#39;.")
	if strings.Contains(body, "The journal holds nothing") {
		t.Error("an empty journal is mentioned next to the error log")
	}

	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerLog{Lines: []string{"2026-12-08T18:09:00+0000 host systemd[1]: mariadb.service: Failed with result 'exit-code'."},
			ErrorLogFile: "/var/log/mariadb/mariadb.log"}, nil
	})
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), "The agent could not read <code>/var/log/mariadb/mariadb.log</code>.",
		"The last 1 lines of <code>mariadb.service</code>'s journal.", "Failed with result &#39;exit-code&#39;.")

	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerLog{Lines: []string{}, ErrorLogFile: "/var/log/mariadb/mariadb.log", ErrorLogRead: true}, nil
	})
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), "<code>/var/log/mariadb/mariadb.log</code> is empty or missing.")
}

func TestDatabaseListenAddresses(t *testing.T) {
	st := ops.DBServerStatus{Service: ops.UnitActive, Reachable: true, BindAddress: "127.0.0.1,10.8.0.5", EventScheduler: "OFF"}
	h, b := databaseHarness(t, st, []string{})
	saved := []state.DBListenAddress{
		{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "10.9.0.0/16"}},
		{Address: "10.8.0.6", Networks: []string{"10.6.0.0/16"}, Disabled: true},
	}
	h.agent.on("db.listen.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.DBListenView{Addresses: saved}, nil })
	var sent []string
	h.agent.on("db.listen.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})

	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body, `<code>bind-address = 127.0.0.1,10.8.0.5</code>`, "<h2>Listen addresses</h2>",
		`<li><code>127.0.0.1</code> <span class="muted">this server only, always</span></li>`,
		`<li><code>10.8.0.5</code> <span>from <code>10.8.0.0/24</code>, <code>10.9.0.0/16</code></span>`,
		`<li class="muted"><code>10.8.0.6</code> <span>from <code>10.6.0.0/16</code></span> <span class="badge">disabled</span>`,
		`<summary>Edit</summary>`, `name="networks" value="10.8.0.0/24, 10.9.0.0/16"`,
		`name="action" value="listen_edit"`, `name="action" value="listen_disable" class="warn"`, `name="action" value="listen_enable" class="go"`,
		`name="action" value="listen_remove"`, `name="action" value="listen_add">Add</button>`)
	if strings.Contains(body, "expected 127.0.0.1") {
		t.Error("the page flags a bind-address that matches the saved, enabled listen addresses")
	}
	if row := body[strings.Index(body, "<code>10.8.0.5</code>"):strings.Index(body, "<summary>Edit</summary>")]; strings.Count(row, "<form ") != 1 {
		t.Errorf("the row's Disable and Remove are not one form with one code field:\n%s", row)
	}
	if edit := strings.Index(body, "<summary>Edit</summary>"); strings.Index(body, `value="listen_disable"`) > edit || strings.Index(body, `value="listen_remove"`) > edit {
		t.Error("Disable and Remove are inside Edit rather than on the row")
	}
	st.BindAddress = "127.0.0.1"
	h.agent.on("db.server.status", func(*api.Actor, string, json.RawMessage) (any, error) { return st, nil })
	wantBody(t, b.do("GET", "/admin/database", nil).Body.String(), `<span class="badge failed">expected 127.0.0.1,10.8.0.5</span>`)

	for _, form := range []url.Values{
		{"action": {"listen_add"}, "address": {"192.168.1.20"}, "networks": {"192.168.1.0/24, 10.0.0.0/8"}},
		{"action": {"listen_edit"}, "address": {"10.8.0.5"}, "networks": {"10.8.0.0/24\n10.7.0.0/16"}},
		{"action": {"listen_disable"}, "address": {"10.8.0.5"}, "networks": {"10.8.0.0/24"}},
		{"action": {"listen_enable"}, "address": {"10.8.0.6"}},
		{"action": {"listen_remove"}, "address": {"10.8.0.5"}},
	} {
		if got := b.do("POST", "/admin/database", form).Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fdatabase" {
			t.Errorf("%v went to %q", form, got)
		}
	}
	const keep = `{"address":"10.8.0.6","networks":["10.6.0.0/16"],"disabled":true}`
	want := []string{
		`{"addresses":[{"address":"10.8.0.5","networks":["10.8.0.0/24","10.9.0.0/16"]},` + keep + `,{"address":"192.168.1.20","networks":["192.168.1.0/24","10.0.0.0/8"]}]}`,
		`{"addresses":[{"address":"10.8.0.5","networks":["10.8.0.0/24","10.7.0.0/16"]},` + keep + `]}`,
		`{"addresses":[{"address":"10.8.0.5","networks":["10.8.0.0/24","10.9.0.0/16"],"disabled":true},` + keep + `]}`,
		`{"addresses":[{"address":"10.8.0.5","networks":["10.8.0.0/24","10.9.0.0/16"]},{"address":"10.8.0.6","networks":["10.6.0.0/16"]}]}`,
		`{"addresses":[` + keep + `]}`,
	}
	if strings.Join(sent, "\n") != strings.Join(want, "\n") {
		t.Errorf("db.listen.set got\n%s\nwant\n%s", strings.Join(sent, "\n"), strings.Join(want, "\n"))
	}
	for _, form := range []url.Values{
		{"action": {"listen_add"}, "address": {"192.168.1.20"}},
		{"action": {"listen_add"}, "address": {"10.8.0.5"}, "networks": {"10.8.0.0/24"}},
		{"action": {"listen_edit"}, "address": {"10.8.0.9"}, "networks": {"10.8.0.0/24"}},
		{"action": {"listen_edit"}, "address": {"10.8.0.5"}, "networks": {" "}},
		{"action": {"listen_disable"}, "address": {"10.8.0.9"}},
	} {
		if rec := b.do("POST", "/admin/database", form); !strings.Contains(rec.Header().Get("Location"), "error=") {
			t.Errorf("%v = %q", form, rec.Header().Get("Location"))
		}
	}
	if len(sent) != len(want) {
		t.Errorf("a refused form reached the agent: %v", sent[len(want):])
	}
}
