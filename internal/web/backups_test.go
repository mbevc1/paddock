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
				Last:   &ops.BackupRecordView{Plan: "nightly", Result: state.BackupOK, FinishedAt: done, Files: 120, Linked: 118, Bytes: 5 << 20},
				LastOK: done},
			{VhostID: "v00002", Primary: "blog.example.com", Owner: "beta", Status: state.VhostSuspended, Plans: []string{},
				Last: &ops.BackupRecordView{Result: state.BackupFailed, FinishedAt: done, Error: "less than 15 % free"}},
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
		`<td>all vhosts<br><span class="muted">files, databases, the server</span></td>`,
		`<td>2026-12-04 03:00 UTC</td>`,
		`acme <span class="badge suspended">disabled</span>`,
		`<td>owners acme<br><span class="muted">files</span></td>`,
		`<input type="hidden" name="plan" value="nightly">`,
		`120 files, 118 unchanged, 5.0 MB written, by nightly`,
		`<span class="badge failed">failed</span> 2026-12-03 03:02 UTC<br><span class="muted">less than 15 % free</span>`,
		`<span class="badge warn">no plan</span>`,
		`Server<br><span class="muted">state, settings, certificates and password hashes</span>`,
		`<input type="hidden" name="item" value="server">`,
	)
	if strings.Contains(body, "below the floor") || strings.Contains(body, "No backup plan is enabled") {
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
