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
		"nightly: daily at 03:00, all vhosts, files and databases, keeps 7, enabled, last due 2026-12-03 03:00, next 2026-12-04 03:00": {
			BackupPlanArgs: ops.BackupPlanArgs{Name: "nightly", Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true, Enabled: true},
			LastDue:        due, Next: due.AddDate(0, 0, 1)},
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

func TestDescribeRecord(t *testing.T) {
	for want, r := range map[string]ops.BackupRecordView{
		"/var/backups/paddock/v00001/20261203-030000 by plan nightly, ok: 120 files, 118 linked, 2.5 MB written": {
			Location: "/var/backups/paddock", Folder: "v00001/20261203-030000", Plan: "nightly", Result: "ok",
			Files: 120, Linked: 118, Bytes: 5 << 19},
		"/var/backups/paddock/server/20261203-030000 by hand, failed: less than 15 % free": {
			Location: "/var/backups/paddock", Folder: "server/20261203-030000", Result: "failed", Error: "less than 15 % free"},
		"/var/backups/paddock/v00002/20261203-030000 by hand, running": {
			Location: "/var/backups/paddock", Folder: "v00002/20261203-030000", Result: "running"},
	} {
		if got := describeRecord(r); got != want {
			t.Errorf("describeRecord =\n%s\nwant\n%s", got, want)
		}
	}
	if got := mebibytes(uint64(3) << 30); got != "3.0 GB" {
		t.Errorf("mebibytes = %s", got)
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

func TestDescribeDBServer(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true, UptimeSeconds: 7260, DataDir: "/var/lib/mysql",
		Connections: 12, MaxConnections: 151, MaxUsed: 40, ThreadsRunning: 2, SlowQueries: 3, BufferPoolBytes: 128 << 20,
		DataBytes: 5 << 20, Avail: 40 << 30, Size: 100 << 30,
		Vhosts: []ops.DBVhostLoad{{VhostID: "v00001", Primary: "shop.example.com", Owner: "acme", Databases: 2, Bytes: 5 << 20, Connections: 3}}}
	want := `MariaDB 10.11.10, up 2h1m0s.
Connections 12 of 151, at most 40 since start; 2 threads running, 3 slow queries.
Buffer pool 128.0 MB; vhost databases 5.0 MB; 40.0 GB free of 100.0 GB in /var/lib/mysql.
v00001 shop.example.com (acme): 2 databases, 5.0 MB, 3 connections
`
	if got := describeDBServer(st); got != want {
		t.Errorf("describeDBServer =\n%s\nwant\n%s", got, want)
	}
	if got := describeDBServer(ops.DBServerStatus{Service: ops.UnitInactive}); got != "MariaDB is stopped.\n" {
		t.Errorf("stopped = %q", got)
	}
}
