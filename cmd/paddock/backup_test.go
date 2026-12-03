package main

import (
	"slices"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func TestDescribePlan(t *testing.T) {
	due := time.Date(2026, 12, 3, 3, 0, 0, 0, time.Local)
	for want, p := range map[string]ops.BackupPlanView{
		"nightly: daily at 03:00, all vhosts, files and databases, keeps 7, enabled, last due 2026-12-03 03:00": {
			BackupPlanArgs: ops.BackupPlanArgs{Name: "nightly", Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true, Enabled: true},
			LastDue:        due},
		"acme: weekly on Sun at 04:00, owners acme,beta, databases, keeps 4, disabled, last due 2026-12-03 03:00": {
			BackupPlanArgs: ops.BackupPlanArgs{Name: "acme", Schedule: "weekly on Sun at 04:00", Keep: 4, Owners: []string{"acme", "beta"},
				Databases: true}, LastDue: due},
		"server: daily at 02:00, no vhosts, the server, keeps 14, enabled, last due 2026-12-03 03:00": {
			BackupPlanArgs: ops.BackupPlanArgs{Name: "server", Schedule: "daily at 02:00", Keep: 14, Server: true, Enabled: true},
			LastDue:        due},
		"shop: hourly at :15, vhosts v00001, files, keeps 24, enabled, last due 2026-12-03 03:00": {
			BackupPlanArgs: ops.BackupPlanArgs{Name: "shop", Schedule: "hourly at :15", Keep: 24, Vhosts: []string{"v00001"},
				Files: true, Enabled: true}, LastDue: due},
	} {
		if got := describePlan(p); got != want {
			t.Errorf("describePlan =\n%s\nwant\n%s", got, want)
		}
	}
}

func TestList(t *testing.T) {
	if got := list(" acme, ,beta,"); !slices.Equal(got, []string{"acme", "beta"}) {
		t.Errorf("list = %q", got)
	}
	if got := list(""); got != nil {
		t.Errorf("list of nothing = %q", got)
	}
}
