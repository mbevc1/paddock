package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/system"
)

const slowLogSample = `/usr/libexec/mariadbd, Version: 10.11.10-MariaDB (MariaDB Server). started with:
Tcp port: 3306  Unix socket: /var/lib/mysql/mysql.sock
Time		    Id Command	Argument
# Time: 241204  3:00:00
# User@Host: v00001[v00001] @ localhost []
# Thread_id: 8  Schema: v00001_app  QC_hit: No
# Query_time: 2.000213  Lock_time: 0.000010  Rows_sent: 1  Rows_examined: 0
# Rows_affected: 0  Bytes_sent: 63
use v00001_app;
SET timestamp=1733281200;
SELECT SLEEP(2);
# User@Host: v00002_ro[v00002_ro] @ localhost []
# Thread_id: 9  Schema: v00002_blog  QC_hit: No
# Query_time: 11.5  Lock_time: 0.0  Rows_sent: 10  Rows_examined: 250000
SET timestamp=1733281201;
SELECT *
FROM posts
WHERE body LIKE '%x%';
`

func TestParseSlowLog(t *testing.T) {
	got := parseSlowLog([]byte(slowLogSample))
	if len(got) != 2 {
		t.Fatalf("entries = %+v", got)
	}
	want0 := SlowQuery{Time: "2024-12-04 03:00:00", User: "v00001", Schema: "v00001_app", QuerySeconds: 2.000213, LockSeconds: 0.00001,
		RowsSent: 1, Query: "SELECT SLEEP(2);"}
	if got[0] != want0 {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].User != "v00002_ro" || got[1].Time != "2024-12-04 03:00:00" || got[1].RowsExamined != 250000 ||
		got[1].Query != "SELECT *\nFROM posts\nWHERE body LIKE '%x%';" {
		t.Errorf("second = %+v", got[1])
	}
	if got := slowLogTime("2024-12-04T03:00:00.123456Z"); got != "2024-12-04T03:00:00.123456Z" {
		t.Errorf("an ISO time became %q", got)
	}
	long := "# User@Host: v00001[v00001] @ localhost []\n" + strings.Repeat("x", 3000) + "\n"
	if q := parseSlowLog([]byte(long))[0].Query; len(q) != maxSlowLogQuery+3 {
		t.Errorf("a long query kept %d bytes", len(q))
	}
}

func slowLogEnv(t *testing.T, file string) (*env, string) {
	t.Helper()
	e, _, _, _ := activeVhost(t)
	e.run.OnCall(stdinHas("'slow_query_log_file'")).Return(system.Result{Stdout: []byte(
		"datadir\t/var/lib/mysql/\nslow_query_log\tON\nslow_query_log_file\t" + file + "\n")}, nil)
	dir := filepath.Join(e.root, "var/lib/mysql")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return e, dir
}

func TestReadSlowLog(t *testing.T) {
	e, dir := slowLogEnv(t, "host-slow.log")
	var v DBSlowLog
	if err := e.client(0).Call(context.Background(), "db.server.slowlog", nil, "", struct{}{}, &v); err != nil || !v.Enabled || len(v.Entries) != 0 {
		t.Fatalf("a missing log = %+v, %v", v, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-slow.log"), []byte(slowLogSample), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(context.Background(), "db.server.slowlog", nil, "", struct{}{}, &v); err != nil {
		t.Fatal(err)
	}
	if v.File != "/var/lib/mysql/host-slow.log" || v.Bytes != int64(len(slowLogSample)) || len(v.Entries) != 2 || v.Entries[0].User != "v00002_ro" {
		t.Errorf("log = %+v", v)
	}
}

func TestSlowLogStaysInTheDataDir(t *testing.T) {
	e, _ := slowLogEnv(t, "/etc/shadow")
	wantCode(t, e.client(0).Call(context.Background(), "db.server.slowlog", nil, "", struct{}{}, nil), api.CodeInvalidArgument)

	e, dir := slowLogEnv(t, "link.log")
	if err := os.Symlink(filepath.Join(e.root, "etc/passwd"), filepath.Join(dir, "link.log")); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(context.Background(), "db.server.slowlog", nil, "", struct{}{}, nil); err == nil {
		t.Error("read the slow log through a link")
	}
}

func TestTrimSlowLog(t *testing.T) {
	e, dir := slowLogEnv(t, "host-slow.log")
	file := filepath.Join(dir, "host-slow.log")
	if err := os.WriteFile(file, []byte(slowLogSample), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.host.trimSlowLog(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(file); fi.Size() != int64(len(slowLogSample)) {
		t.Error("a small log was emptied")
	}
	if err := os.Truncate(file, slowLogMax+1); err != nil {
		t.Fatal(err)
	}
	if err := e.host.trimSlowLog(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(file); fi.Size() != 0 {
		t.Errorf("a %d-byte log was not emptied", fi.Size())
	}
}
