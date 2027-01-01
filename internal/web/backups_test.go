package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func backupsHarness(t *testing.T, st ops.BackupStatusView) (*harness, *browser) {
	t.Helper()
	h, b := adminOverviewHarness(t)
	h.agent.on("backup.status", func(*api.Actor, string, json.RawMessage) (any, error) { return st, nil })
	return h, b
}

func TestBackupsPage(t *testing.T) {
	done := time.Date(2026, 12, 3, 3, 2, 0, 0, time.UTC)
	st := ops.BackupStatusView{
		BackupLocationView: ops.BackupLocationView{Location: "/var/backups/paddock", FloorPct: 15},
		Avail:              40 << 30, Size: 100 << 30,
		Plans: []ops.BackupPlanView{
			{BackupPlanArgs: ops.BackupPlanArgs{Name: "nightly", Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true,
				Server: true, Enabled: true}, Next: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)},
			{BackupPlanArgs: ops.BackupPlanArgs{Name: "acme", Schedule: "weekly on Sun at 04:00", Keep: 4, Owners: []string{"acme"},
				Files: true}},
		},
		Items: []ops.BackupItemView{
			{VhostID: "v00001", Primary: "shop.example.com", Owner: "acme", Status: state.VhostActive, Plans: []string{"nightly"},
				Last: &ops.BackupRecordView{Plan: "nightly", Result: state.BackupOK, FinishedAt: done, Files: 120, Linked: 118, Bytes: 5 << 20,
					Size: 1288 << 20},
				LastOK: done},
			{VhostID: "v00002", Primary: "blog.example.com", Owner: "beta", Status: state.VhostSuspended, Plans: []string{},
				Last: &ops.BackupRecordView{Result: state.BackupFailed, FinishedAt: done, Error: "less than 15 % free"}},
			{VhostID: "library-o00003", Library: true, Owner: "acme", Plans: []string{"acme"},
				Last: &ops.BackupRecordView{Result: state.BackupOK, FinishedAt: done, Files: 2, Linked: 1, Bytes: 2048}},
			{VhostID: "server", Plans: []string{"nightly"}},
		},
	}
	_, b := backupsHarness(t, st)
	body := b.do("GET", "/admin/backups", nil).Body.String()
	wantBody(t, body,
		`<a href="/admin/backups" aria-current="page">Backups</a>`,
		`<code>/var/backups/paddock</code>`,
		`40.0 GB of 100.0 GB (40 %)`,
		`<span class="tile-label">Plans enabled</span><span class="tile-value">1</span>`,
		`<span class="tile-label">Failing</span><span class="tile-value">1</span>`,
		`<td>all vhosts<br><span class="muted">files, databases, the server, keeps 7</span></td>`,
		`<td class="wider-only">2026-12-04 03:00 UTC</td>`,
		`acme <span class="badge suspended">disabled</span>`,
		`<td>owners acme<br><span class="muted">files, keeps 4</span></td>`,
		`<input type="hidden" name="plan" value="nightly">`,
		`<th>Latest backup (size)</th>`,
		`1.3 GB in 120 files, 118 unchanged, 5.0 MB written, by nightly`,
		`<span class="muted">2 files, 1 unchanged, 2 KB written, by hand</span>`,
		`<span class="badge failed">failed</span> 2026-12-03 03:02 UTC<br><span class="muted">less than 15 % free</span>`,
		`<span class="badge warn">no plan</span>`,
		`Server<br><span class="muted">state, settings, certificates and password hashes</span>`,
		`<input type="hidden" name="item" value="server">`,
		`<td>Library <code class="muted id">library-o00003</code><br><span class="muted">acme</span></td>`,
		`<input type="hidden" name="item" value="library-o00003">`,
		`<a href="/vhosts/v00001?tab=backups">shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`,
	)
	if strings.Contains(body, `href="/vhosts/library-`) {
		t.Error("the library links to a vhost page")
	}
	for _, want := range []string{`<button type="submit" name="action" value="disable" class="warn small">Disable</button>`,
		`<button type="submit" name="action" value="enable" class="go small">Enable</button>`} {
		if n := strings.Count(body, want); n != 1 {
			t.Errorf("%d of %s, want one", n, want)
		}
	}
	if strings.Contains(body, `badge failed">below the floor`) || strings.Contains(body, "No backup plan is enabled") {
		t.Error("the page warns without cause")
	}
}

func TestBackupsPageWarnings(t *testing.T) {
	st := ops.BackupStatusView{BackupLocationView: ops.BackupLocationView{Location: "/var/backups/paddock", FloorPct: 15},
		Avail: 10 << 30, Size: 100 << 30, Items: []ops.BackupItemView{{VhostID: "server", Plans: []string{}}}}
	_, b := backupsHarness(t, st)
	wantBody(t, b.do("GET", "/admin/backups", nil).Body.String(),
		`<span class="badge failed">below the floor</span>`,
		`less free space than the 15 % floor`,
		`No backup plan is enabled`,
		`No backup plans.`,
	)
	st.Size = 0
	_, b = backupsHarness(t, st)
	wantBody(t, b.do("GET", "/admin/backups", nil).Body.String(), `<span class="tile-text"><span class="muted">unknown</span></span>`)
}

func TestBackupsActions(t *testing.T) {
	h, b := backupsHarness(t, ops.BackupStatusView{})
	asked := map[string]string{}
	for _, op := range []string{"backup.run", "backup.plan.run"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			asked[op] = string(raw)
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, form := range []url.Values{{"action": {"run"}, "item": {"server"}}, {"action": {"run-plan"}, "plan": {"nightly"}}} {
		rec := b.do("POST", "/admin/backups", form)
		if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fadmin%2Fbackups" {
			t.Errorf("%s went to %q", form.Get("action"), got)
		}
	}
	if asked["backup.run"] != `{"vhost_id":"server"}` || asked["backup.plan.run"] != `{"name":"nightly"}` {
		t.Errorf("asked %v", asked)
	}
	rec := b.do("POST", "/admin/backups", url.Values{"action": {"restore"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("unknown action = %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestBackupsPageIsForAdmins(t *testing.T) {
	_, b := vhostBrowser(t)
	if rec := b.do("GET", "/admin/backups", nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("an owner got the backups page: %d", rec.Code)
	}
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/admin/backups"`) {
		t.Error("an owner sees the Backups tab")
	}
}

// planHarness is an admin browser whose agent holds plans and records each write.
func planHarness(t *testing.T, plans ...ops.BackupPlanView) (*harness, *browser, map[string]string) {
	t.Helper()
	h, b := backupsHarness(t, ops.BackupStatusView{})
	asked := map[string]string{}
	h.agent.on("backup.plans", func(*api.Actor, string, json.RawMessage) (any, error) { return plans, nil })
	for _, op := range []string{"backup.plan.add", "backup.plan.edit", "backup.plan.remove", "backup.plan.set", "backup.location"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			asked[op] = string(raw)
			return nil, nil
		})
	}
	return h, b, asked
}

func TestNewPlanForm(t *testing.T) {
	_, b, asked := planHarness(t)
	body := b.do("GET", "/admin/backups/plans/new", nil).Body.String()
	wantBody(t, body,
		`<form method="post" action="/admin/backups/plans" class="stack">`,
		`<input type="checkbox" name="files" checked>`,
		`<input type="checkbox" name="server">`,
		`<input type="radio" name="scope" value="all" checked>`,
		`<input type="checkbox" name="owners" value="Acme Ltd"> Acme Ltd`,
		`<input type="checkbox" name="vhosts" value="v00002"> blog.example.org`,
		`<option value="daily" selected>daily</option>`,
		`<input name="at" type="time" value="03:00">`,
		`name="keep" type="number" min="1" max="366" value="7"`,
		`<input type="checkbox" name="enabled" checked> Enabled`,
		`<a class="button secondary" href="/admin/backups">Back</a>`,
	)

	form := url.Values{"name": {"weekly"}, "files": {"on"}, "server": {"on"}, "scope": {"vhosts"}, "vhosts": {"v00001", "v00002"},
		"every": {"weekly"}, "at": {"04:30"}, "day": {"Sun"}, "keep": {"4"}}
	wantRedirect(t, b.do("POST", "/admin/backups/plans", form), "/admin/backups")
	if got := asked["backup.plan.add"]; got != `{"name":"weekly","schedule":"weekly on Sun at 04:30","keep":4,"vhosts":["v00001","v00002"],"files":true,"databases":false,"server":true,"enabled":false}` {
		t.Errorf("add asked %s", got)
	}
}

func TestPlanFormRefusals(t *testing.T) {
	h, b, asked := planHarness(t)
	form := url.Values{"name": {"acme"}, "files": {"on"}, "scope": {"owners"}, "every": {"daily"}, "at": {"02:00"}, "keep": {"3"}}
	rec := b.do("POST", "/admin/backups/plans", form)
	if rec.Code != http.StatusOK || asked["backup.plan.add"] != "" {
		t.Fatalf("a plan without owners went through: %d %v", rec.Code, asked)
	}
	wantBody(t, rec.Body.String(), "Tick at least one owner", `<input name="name" value="acme"`,
		`<input type="radio" name="scope" value="owners" checked>`, `<input name="at" type="time" value="02:00">`)

	h.agent.on("backup.plan.add", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "backup plan acme already exists")
	})
	form.Set("scope", "all")
	rec = b.do("POST", "/admin/backups/plans", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("a refused plan = %d", rec.Code)
	}
	wantBody(t, rec.Body.String(), "backup plan acme already exists")

	form.Set("keep", "many")
	wantBody(t, b.do("POST", "/admin/backups/plans", form).Body.String(), "Keep must be a number.")
}

func TestEditPlan(t *testing.T) {
	plan := ops.BackupPlanView{BackupPlanArgs: ops.BackupPlanArgs{Name: "acme", Schedule: "hourly at :15", Keep: 24,
		Owners: []string{"Blue Fox"}, Databases: true, Enabled: true}}
	_, b, asked := planHarness(t, plan)
	body := b.do("GET", "/admin/backups/plans/acme", nil).Body.String()
	wantBody(t, body,
		`<form method="post" action="/admin/backups/plans/acme" class="stack">`,
		`<input type="checkbox" name="files"> Files`,
		`<input type="radio" name="scope" value="owners" checked>`,
		`<input type="checkbox" name="owners" value="Blue Fox" checked>`,
		`<option value="hourly" selected>hourly</option>`,
		`<input name="at" type="time" value="00:15">`,
	)
	if strings.Contains(body, `<input name="name"`) {
		t.Error("the edit form offers to rename the plan")
	}
	if rec := b.do("GET", "/admin/backups/plans/monthly", nil); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown plan = %d", rec.Code)
	}

	form := url.Values{"databases": {"on"}, "enabled": {"on"}, "scope": {"all"}, "every": {"every:30"}, "keep": {"48"}}
	wantRedirect(t, b.do("POST", "/admin/backups/plans/acme", form), "/admin/backups")
	if got := asked["backup.plan.edit"]; got != `{"name":"acme","schedule":"every 30m","keep":48,"files":false,"databases":true,"server":false,"enabled":true}` {
		t.Errorf("edit asked %s", got)
	}

	wantRedirect(t, b.do("POST", "/admin/backups", url.Values{"action": {"remove"}, "plan": {"acme"}}), "/admin/backups")
	if got := asked["backup.plan.remove"]; got != `{"name":"acme"}` {
		t.Errorf("remove asked %s", got)
	}
	for action, want := range map[string]string{"enable": `{"name":"acme","enabled":true}`, "disable": `{"name":"acme","enabled":false}`} {
		wantRedirect(t, b.do("POST", "/admin/backups", url.Values{"action": {action}, "plan": {"acme"}}), "/admin/backups")
		if got := asked["backup.plan.set"]; got != want {
			t.Errorf("%s asked %s", action, got)
		}
	}
}

func TestBackupLocationForm(t *testing.T) {
	_, b, asked := planHarness(t)
	wantBody(t, b.do("GET", "/admin/backups", nil).Body.String(),
		`<input type="hidden" name="was" value="">`, `name="floor" type="number" min="0" max="90"`)
	same := url.Values{"action": {"location"}, "location": {"/var/backups/paddock"}, "was": {"/var/backups/paddock"}, "floor": {"10"}}
	wantRedirect(t, b.do("POST", "/admin/backups", same), "/admin/backups")
	if got := asked["backup.location"]; got != `{"floor_pct":10}` {
		t.Errorf("an unchanged location asked %s", got)
	}
	moved := url.Values{"action": {"location"}, "location": {"/mnt/backups"}, "was": {"/var/backups/paddock"}, "floor": {"15"}}
	wantRedirect(t, b.do("POST", "/admin/backups", moved), "/admin/backups")
	if got := asked["backup.location"]; got != `{"path":"/mnt/backups","floor_pct":15}` {
		t.Errorf("a new location asked %s", got)
	}
	rec := b.do("POST", "/admin/backups", url.Values{"action": {"location"}, "floor": {"lots"}})
	if !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("a bad floor = %q", rec.Header().Get("Location"))
	}
}
