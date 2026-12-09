package ops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/system"
)

const serverValues = "Uptime\t7200\nThreads_connected\t12\nMax_used_connections\t40\nThreads_running\t2\nQuestions\t72000\n" +
	"Slow_queries\t3\nAborted_connects\t1\nInnodb_buffer_pool_reads\t50\nInnodb_buffer_pool_read_requests\t10000\n" +
	"max_connections\t151\ninnodb_buffer_pool_size\t134217728\nbind_address\t127.0.0.1\nevent_scheduler\tOFF\ndatadir\t/var/lib/mysql/\n"

func stdinHas(s string) func(system.Call) bool {
	return func(c system.Call) bool { return strings.Contains(string(c.Stdin), s) }
}

func TestDBServerStatus(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 30 << 30, 100 << 30, nil }
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	e.run.On("/usr/bin/mariadb-upgrade").Return(system.Result{ExitCode: 1}, &system.ExitError{Program: "mariadb-upgrade", ExitCode: 1})
	e.run.OnCall(stdinHas("SHOW GLOBAL STATUS")).Return(system.Result{Stdout: []byte(serverValues)}, nil)
	e.run.OnCall(stdinHas("information_schema.schemata")).Return(system.Result{Stdout: []byte("v00001_app\t1048576\nv00001_empty\t0\nv00099_gone\t5\n")}, nil)
	e.run.OnCall(stdinHas("processlist")).Return(system.Result{Stdout: []byte("v00001\t2\t5\nv00001_ro\t1\t40\nv00099\t3\t1\n")}, nil)

	var st DBServerStatus
	if err := e.client(0).Call(ctx, "db.server.status", nil, "", struct{}{}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Version != "10.11.10" || st.Service != UnitActive || !st.Reachable || st.UpgradeNeeded || st.UptimeSeconds != 7200 ||
		st.Connections != 12 || st.MaxConnections != 151 || st.MaxUsed != 40 || st.Queries != 72000 || st.SlowQueries != 3 ||
		st.BufferPoolBytes != 128<<20 || st.BufferPoolHit != 99.5 || st.BindAddress != "127.0.0.1" || st.EventScheduler != "OFF" ||
		st.DataDir != "/var/lib/mysql" || st.DataBytes != 1048581 || st.Avail != 30<<30 {
		t.Errorf("status = %+v", st)
	}
	want := DBVhostLoad{VhostID: "v00001", Primary: "shop.example.com", OwnerID: owner.OwnerID, Owner: "acme", Databases: 2, Bytes: 1 << 20, Connections: 3, LongestSeconds: 40}
	if len(st.Vhosts) != 1 || st.Vhosts[0] != want {
		t.Errorf("vhosts = %+v", st.Vhosts)
	}

	wantCode(t, web.Call(ctx, "db.server.status", owner, "", struct{}{}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "db.server.log", owner, "", struct{}{}, nil), api.CodeForbidden)
}

func TestDBServerStopped(t *testing.T) {
	e, _, _, mark := activeVhost(t)
	e.run.OnFunc(func(argv []string) bool { return strings.HasSuffix(argv[len(argv)-1], mariadbUnit) }).
		Return(system.Result{ExitCode: systemctlNotActive}, &system.ExitError{Program: "systemctl", ExitCode: systemctlNotActive})
	var st DBServerStatus
	if err := e.client(0).Call(context.Background(), "db.server.status", nil, "", struct{}{}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Service != UnitInactive || st.Reachable || st.Version != "" || len(st.Vhosts) != 1 || st.BufferPoolHit != -1 {
		t.Errorf("a stopped server = %+v", st)
	}
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == "/usr/bin/mariadb" {
			t.Errorf("queried a stopped server: %v", c.Argv)
		}
	}
}

func TestDBServerUnreachable(t *testing.T) {
	e, _, _, _ := activeVhost(t)
	e.run.On("/usr/bin/mariadb").Fail("ERROR 2002 (HY000): Can't connect")
	var st DBServerStatus
	if err := e.client(0).Call(context.Background(), "db.server.status", nil, "", struct{}{}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Service != UnitActive || st.Reachable {
		t.Errorf("an unreachable server = %+v", st)
	}
}

func TestDBServerLog(t *testing.T) {
	e, _, _, _ := activeVhost(t)
	e.run.On(journalctl, "--unit="+mariadbUnit).Return(system.Result{Stdout: []byte("2026-12-04T03:00:00+0000 host mariadbd[1]: ready\n")}, nil)
	var log DBServerLog
	if err := e.client(0).Call(context.Background(), "db.server.log", nil, "", struct{}{}, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Lines) != 1 || !strings.HasSuffix(log.Lines[0], "ready") {
		t.Errorf("log = %+v", log)
	}
}

// systemd 252, on EL9, exits 1 without a message when --show-cursor finds no entry to place.
func TestDBServerLogWithNoEntries(t *testing.T) {
	e, _, _, _ := activeVhost(t)
	e.run.On(journalctl, "--unit="+mariadbUnit).Fail("").Times(1)
	var log DBServerLog
	if err := e.client(0).Call(context.Background(), "db.server.log", nil, "", struct{}{}, &log); err != nil || len(log.Lines) != 0 {
		t.Fatalf("an empty journal = %+v, %v", log, err)
	}

	e.run.On(journalctl, "--unit="+mariadbUnit).Fail("Failed to open journal: Permission denied")
	wantCode(t, e.client(0).Call(context.Background(), "db.server.log", nil, "", struct{}{}, &log), api.CodeApplyFailed)
}

func TestDBServerErrorLog(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.run.On(journalctl, "--unit="+mariadbUnit).Return(system.Result{Stdout: []byte("2026-12-04T03:00:00+0000 host systemd[1]: Started MariaDB.\n")}, nil)
	var log DBServerLog
	if err := e.client(0).Call(ctx, "db.server.log", nil, "", struct{}{}, &log); err != nil {
		t.Fatal(err)
	}
	if log.ErrorLogFile != "/var/log/mariadb/mariadb.log" || !log.ErrorLogRead || len(log.ErrorLog) != 0 || len(log.Lines) != 1 {
		t.Errorf("a missing error log = %+v", log)
	}

	dir := filepath.Join(e.root, "var/log/mariadb")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= dbLogRows+50; i++ {
		fmt.Fprintf(&b, "2026-12-08 18:%02d:00 0 [Note] line %d\n", i%60, i)
	}
	b.WriteString(strings.Repeat("x", maxLogLine+10) + "\n")
	if err := os.WriteFile(filepath.Join(dir, "mariadb.log"), []byte(b.String()), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "db.server.log", nil, "", struct{}{}, &log); err != nil {
		t.Fatal(err)
	}
	if n := len(log.ErrorLog); n != dbLogRows || !strings.HasSuffix(log.ErrorLog[n-2], "line 150") || len(log.ErrorLog[n-1]) != maxLogLine+3 {
		t.Errorf("error log = %d lines, last %q", n, log.ErrorLog[max(0, n-2):])
	}

	if err := os.Remove(filepath.Join(dir, "mariadb.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.root, "etc/passwd"), filepath.Join(dir, "mariadb.log")); err != nil {
		t.Fatal(err)
	}
	log = DBServerLog{}
	if err := e.client(0).Call(ctx, "db.server.log", nil, "", struct{}{}, &log); err != nil || log.ErrorLogRead || len(log.ErrorLog) != 0 || len(log.Lines) != 1 {
		t.Errorf("an error log behind a link = %+v, %v", log, err)
	}
}

func TestDBServerRestart(t *testing.T) {
	ctx := context.Background()
	e, web, owner, mark := activeVhost(t)
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	var v DBServerRestart
	if err := e.client(0).Await(ctx, "db.server.restart", nil, "", struct{}{}, &v); err != nil || v.Version != "10.11.10" {
		t.Fatalf("restart = %+v, %v", v, err)
	}
	if !slices.ContainsFunc(e.run.Calls()[mark:], func(c system.Call) bool {
		return slices.Equal(c.Argv, []string{"/usr/bin/systemctl", "restart", mariadbUnit})
	}) {
		t.Error("MariaDB was not restarted")
	}

	wantCode(t, web.Call(ctx, "db.server.restart", owner, "", struct{}{}, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	if v := runJob(t, web, "db.server.restart", admin, struct{}{}); v.Error != nil {
		t.Errorf("an admin with an open window could not restart: %+v", v.Error)
	}
}

func TestDBServerRestartFails(t *testing.T) {
	e, _, _, _ := activeVhost(t)
	e.run.On("/usr/bin/systemctl", "restart", mariadbUnit).Fail("Job for mariadb.service failed")
	wantCode(t, e.client(0).Await(context.Background(), "db.server.restart", nil, "", struct{}{}, nil), api.CodeApplyFailed)
}

func TestDBServerUpgrade(t *testing.T) {
	ctx := context.Background()
	e, _, _, mark := activeVhost(t)
	notNeeded := &system.ExitError{Program: "mariadb-upgrade", ExitCode: 1}
	e.run.On("/usr/bin/mariadb-upgrade", "--check-if-upgrade-is-needed").Return(system.Result{ExitCode: 1}, notNeeded).Times(1)
	wantCode(t, e.client(0).Await(ctx, "db.server.upgrade", nil, "", struct{}{}, nil), api.CodeConflict)

	e.run.On("/usr/bin/mariadb-upgrade", "--check-if-upgrade-is-needed").Return(system.Result{}, nil).Times(1)
	e.run.On("/usr/bin/mariadb-upgrade", "--check-if-upgrade-is-needed").Return(system.Result{ExitCode: 1}, notNeeded)
	var v DBServerUpgrade
	if err := e.client(0).Await(ctx, "db.server.upgrade", nil, "", struct{}{}, &v); err != nil || v.UpgradeNeeded {
		t.Fatalf("upgrade = %+v, %v", v, err)
	}
	upgrades := 0
	for _, c := range e.run.Calls()[mark:] {
		if slices.Equal(c.Argv, []string{"/usr/bin/mariadb-upgrade", "--silent"}) {
			upgrades++
		}
	}
	if upgrades != 1 {
		t.Errorf("mariadb-upgrade ran %d times, want once after the refusal", upgrades)
	}
}

func TestDBServerErrorLogFollow(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	dir := filepath.Join(e.root, "var/log/mariadb")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "mariadb.log")
	if err := os.WriteFile(file, []byte("a\nb\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var log DBServerLog
	if err := web.Call(ctx, "db.server.log", admin, "", struct{}{}, &log); err != nil || !slices.Equal(log.ErrorLog, []string{"a", "b"}) || log.ErrorLogCursor == "" {
		t.Fatalf("error log = %+v, %v", log, err)
	}
	follow := func(op, cursor string) LogFollow {
		t.Helper()
		var f LogFollow
		if err := web.Call(ctx, op, admin, "", DBLogFollowArgs{Cursor: cursor}, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := follow("db.server.log.follow.start", log.ErrorLogCursor); len(f.Lines) != 0 || f.Cursor != log.ErrorLogCursor {
		t.Errorf("nothing new = %+v", f)
	}
	fh, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteString("c\n"); err != nil {
		t.Fatal(err)
	}
	_ = fh.Close()
	f := follow("db.server.log.follow", log.ErrorLogCursor)
	if !slices.Equal(f.Lines, []string{"c"}) || f.Rotated {
		t.Errorf("a new line = %+v", f)
	}
	if err := os.Rename(file, file+"-20261209"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("d\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if f := follow("db.server.log.follow", f.Cursor); !slices.Equal(f.Lines, []string{"d"}) || !f.Rotated {
		t.Errorf("after a rotation = %+v", f)
	}

	wantCode(t, web.Call(ctx, "db.server.log.follow", owner, "", DBLogFollowArgs{Cursor: f.Cursor}, nil), api.CodeForbidden)

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file+"-20261209", file); err != nil {
		t.Fatal(err)
	}
	log = DBServerLog{}
	if err := web.Call(ctx, "db.server.log", admin, "", struct{}{}, &log); err != nil || log.ErrorLogRead {
		t.Errorf("a hard-linked error log was read: %+v, %v", log, err)
	}
	wantCode(t, web.Call(ctx, "db.server.log.follow", admin, "", DBLogFollowArgs{Cursor: f.Cursor}, nil), api.CodeInvalidArgument)
}
