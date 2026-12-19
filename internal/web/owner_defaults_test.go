package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestOwnerDefaultsPage(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.defaults.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LimitsView{MaxVhosts: 1, DiskMB: 10240, MaxDatabases: 1, MaxDBUsers: 1, MaxAccessAccounts: 1, PHPVersions: []string{"8.3"},
			MemoryMaxMB: 2048, CPUQuotaPct: 200, TasksMax: 512, PMMaxChildren: 10, MaxUserConnections: 20, MaxCronJobs: 5,
			MaxMailPerHour: 100, MaxMailPerDay: 500, MaxCollaborators: 3}, nil
	})
	body := b.do("GET", "/admin/owners/defaults", nil).Body.String()
	wantBody(t, body, `<form method="post" action="/admin/owners/defaults" class="grid">`,
		`<input name="max_mail_per_hour" type="number" min="0" value="100">`, `<input name="max_mail_per_day" type="number" min="0" value="500">`,
		`<label>Collaborators <input name="max_collaborators" type="number" min="0" value="3"></label>`,
		`<input name="max_vhosts" type="number" min="0" value="1">`, `<input name="disk_mb" type="number" min="0" value="10240">`,
		`<input type="checkbox" name="php_versions" value="8.3" checked> 8.3`, `<input type="checkbox" name="php_versions" value="8.2"> 8.2`,
		"Only owners created after a change get the new defaults")
	owners := b.do("GET", "/admin/owners", nil).Body.String()
	wantBody(t, owners, `<h2>New owner <span class="aside">(starts with the <a href="/admin/owners/defaults">default limits</a>)</span></h2>`)
	if strings.Contains(owners, "A new owner starts with") {
		t.Error("the old sentence under the heading is still there")
	}

	var sent ops.LimitsArgs
	h.agent.on("owner.defaults.set", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		return ops.LimitsView{}, json.Unmarshal(args, &sent)
	})
	rec := b.do("POST", "/admin/owners/defaults", url.Values{"max_vhosts": {"3"}, "disk_mb": {"5120"}, "max_mail_per_hour": {"40"}, "max_mail_per_day": {"200"}, "max_collaborators": {"5"}, "php_versions": {"8.3", "8.2"}})
	wantRedirect(t, rec, "/admin/owners/defaults?flash=Default+limits+saved.+Owners+created+from+now+on+get+them.")
	if sent.MaxVhosts == nil || *sent.MaxVhosts != 3 || sent.DiskMB == nil || *sent.DiskMB != 5120 || sent.PHPVersions == nil || len(*sent.PHPVersions) != 2 ||
		sent.MaxMailPerHour == nil || *sent.MaxMailPerHour != 40 || sent.MaxMailPerDay == nil || *sent.MaxMailPerDay != 200 ||
		sent.MaxCollaborators == nil || *sent.MaxCollaborators != 5 {
		t.Errorf("sent %+v", sent)
	}

	h.agent.on("owner.defaults.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	wantBody(t, b.do("GET", "/admin/owners/defaults", nil).Body.String(), "Confirm admin access")
}
