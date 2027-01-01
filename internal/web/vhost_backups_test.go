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
)

func backupsView() ops.VhostBackupsView {
	return ops.VhostBackupsView{
		Plans: []ops.BackupCoverView{{Name: "nightly", Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true}},
		Backups: []ops.VhostBackupView{
			{Name: "20261204-030000", Plan: "nightly", FinishedAt: time.Date(2026, 12, 4, 3, 2, 0, 0, time.UTC), Files: true,
				Bytes: 5 << 20, Size: 1288 << 20, Databases: []string{"v00006_shop", "v00006_old"}},
			{Name: "20261203-120000", FinishedAt: time.Date(2026, 12, 3, 12, 1, 0, 0, time.UTC), Databases: []string{}},
			{Name: "20261202-120000", FinishedAt: time.Date(2026, 12, 2, 12, 1, 0, 0, time.UTC), Files: true, Bytes: 3 << 20,
				Databases: []string{}},
		},
	}
}

func TestVhostPageBackups(t *testing.T) {
	h, b := vhostBrowser(t)
	view := backupsView()
	h.agent.on("backup.vhost", func(*api.Actor, string, json.RawMessage) (any, error) { return view, nil })
	wantBody(t, allTabs(b, "/vhosts/v00006"),
		"Backed up by <strong>nightly</strong> (daily at 03:00, keeps 7).",
		`<td>2026-12-04 03:02 UTC</td>`,
		`<th>Holds (size)</th>`,
		`<td>files, 2 databases <span class="muted">(1.3 GB)</span></td>`,
		`<td>files <span class="muted">(3.0 MB written)</span></td>`,
		`<td><span class="muted">–</span></td>`,
		`<td class="wide-only">by hand</td>`,
		`<a class="button secondary small" href="/vhosts/v00006/backups/20261204-030000">Restore</a>`,
	)
	view = ops.VhostBackupsView{Plans: []ops.BackupCoverView{}, Backups: []ops.VhostBackupView{}}
	wantBody(t, allTabs(b, "/vhosts/v00006"), "No backup plan covers this vhost; ask an admin to add one.", "No backups yet.")
}

func TestBackupRestorePage(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("backup.vhost", func(*api.Actor, string, json.RawMessage) (any, error) { return backupsView(), nil })
	body := b.do("GET", "/vhosts/v00006/backups/20261204-030000", nil).Body.String()
	wantBody(t, body,
		`<span aria-current="page">Backup 2026-12-04 03:02 UTC</span>`,
		`<input type="hidden" name="what" value="files">`,
		`<option value="all">public/ and private/</option>`,
		`<select name="database"><option>v00006_shop</option></select>`,
		"It also holds v00006_old, which the vhost no longer has",
		`action="/vhosts/v00006/backups/20261204-030000/download"`,
		`<a class="button secondary" href="/vhosts/v00006?tab=backups">Back</a>`,
	)
	wantBody(t, b.do("GET", "/vhosts/v00006/backups/20261203-120000", nil).Body.String(),
		"This backup holds no files.", "This backup holds no dump of a database the vhost has now.")
	if rec := b.do("GET", "/vhosts/v00006/backups/20200101-000000", nil); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown backup = %d", rec.Code)
	}
}

func TestRestoreBackupActions(t *testing.T) {
	h, b := vhostBrowser(t)
	asked := map[string][]string{}
	for _, op := range []string{"backup.restore", "backup.download"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			asked[op] = append(asked[op], string(raw))
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	const page = "/vhosts/v00006/backups/20261204-030000"
	for _, tc := range []struct {
		path string
		form url.Values
		tab  string
	}{
		{page + "/restore", url.Values{"what": {"files"}, "files": {"all"}}, "backups"},
		{page + "/restore", url.Values{"what": {"database"}, "database": {"v00006_shop"}}, "backups"},
		{page + "/download", url.Values{}, "files"},
	} {
		rec := b.do("POST", tc.path, tc.form)
		if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next=%2Fvhosts%2Fv00006%3Ftab%3D"+tc.tab {
			t.Errorf("%s %v went to %q", tc.path, tc.form, got)
		}
	}
	want := `{"vhost_id":"v00006","backup":"20261204-030000","files":"all"} {"vhost_id":"v00006","backup":"20261204-030000","database":"v00006_shop"}`
	if got := strings.Join(asked["backup.restore"], " "); got != want {
		t.Errorf("restore asked %s", got)
	}
	if got := strings.Join(asked["backup.download"], " "); got != `{"vhost_id":"v00006","backup":"20261204-030000"}` {
		t.Errorf("download asked %s", got)
	}
}
