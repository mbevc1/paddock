package ops

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// dumpVhost is an active vhost with database v00001_shop whose files count as the vhost's.
func dumpVhost(t *testing.T) (*env, *agent.Client, *api.Actor, func(op string, args any) (state.JobStatus, *api.Error, DumpResult)) {
	t.Helper()
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(context.Background(), "db.create", owner, "", DBArgs{VhostID: "v00001", Suffix: "shop"}, nil); err != nil {
		t.Fatal(err)
	}
	e.host.FS.Owns = func(uint32, int) bool { return true }
	schedulerIs(e, "OFF")
	run := func(op string, args any) (state.JobStatus, *api.Error, DumpResult) {
		t.Helper()
		v := runJob(t, web, op, owner, args)
		var res DumpResult
		if v.Result != nil {
			if err := json.Unmarshal(v.Result, &res); err != nil {
				t.Fatal(err)
			}
		}
		return v.Status, v.Error, res
	}
	return e, web, owner, run
}

// schedulerIs answers the agent's query for MariaDB's event_scheduler setting; the returned
// rule's Return changes the answer.
func schedulerIs(e *env, value string) *system.Rule {
	return e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "@@GLOBAL.event_scheduler") }).
		Return(system.Result{Stdout: []byte(value + "\n")}, nil)
}

func writeDump(t *testing.T, e *env, name string, body []byte) {
	t.Helper()
	dir := filepath.Join(e.root, "srv/www/v00001", DumpsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func lastCall(e *env, program string) (system.Call, bool) {
	calls := e.run.Calls()
	for i := len(calls) - 1; i >= 0; i-- {
		if slices.Contains(calls[i].Argv, program) {
			return calls[i], true
		}
	}
	return system.Call{}, false
}

func TestDBImport(t *testing.T) {
	e, _, _, run := dumpVhost(t)
	const sql = "CREATE TABLE t (id int);\n"
	writeDump(t, e, "shop.sql.gz", gzipped(t, sql))

	status, apiErr, res := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "shop.sql.gz"})
	if status != state.JobSucceeded || res.Database != "v00001_shop" {
		t.Fatalf("import = %s %+v %+v", status, apiErr, res)
	}
	call, ok := lastCall(e, mariadbBin)
	if !ok {
		t.Fatal("the client did not run")
	}
	uid := vhostState(t, e).UID
	want := asVhost(state.Vhost{ID: "v00001", UID: uid}, mariadbBin, "--one-database", "v00001_shop")
	if !slices.Equal(call.Argv, want) || !strings.HasPrefix(strings.Join(call.Argv, " "), "/usr/bin/setpriv --reuid=") {
		t.Errorf("argv = %q, want %q", call.Argv, want)
	}
	if string(call.Stdin) != sql {
		t.Errorf("stdin = %q, want the decompressed dump", call.Stdin)
	}

	e.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, mariadbBin) }).
		Fail("ERROR 1064 (42000) at line 3: You have an error in your SQL syntax\nmore detail").Times(1)
	writeDump(t, e, "bad.sql", []byte("nonsense"))
	status, apiErr, _ = run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "bad.sql"})
	if status != state.JobFailed || apiErr.Code != api.CodeInvalidArgument ||
		apiErr.Message != "importing bad.sql into v00001_shop failed: ERROR 1064 (42000) at line 3: You have an error in your SQL syntax" {
		t.Errorf("failed import = %s %+v", status, apiErr)
	}

	writeDump(t, e, "plain.sql.gz", []byte("not gzip"))
	for _, tc := range []struct {
		args DBImportArgs
		code api.Code
	}{
		{DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "missing.sql"}, api.CodeNotFound},
		{DBImportArgs{VhostID: "v00001", Suffix: "other", File: "shop.sql.gz"}, api.CodeNotFound},
		{DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "../logs/error.log"}, api.CodeInvalidArgument},
		{DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "plain.sql.gz"}, api.CodeInvalidArgument},
	} {
		if status, apiErr, _ := run("db.import", tc.args); status != state.JobFailed || apiErr.Code != tc.code {
			t.Errorf("import %+v = %s %+v, want %s", tc.args, status, apiErr, tc.code)
		}
	}
}

func TestDBExport(t *testing.T) {
	e, _, _, run := dumpVhost(t)
	e.host.Now = func() time.Time { return time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC) }
	e.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, mariadbDumpBin) }).
		Return(system.Result{Stdout: []byte("-- dump\n")}, nil).Times(1)

	status, apiErr, res := run("db.export", DBArgs{VhostID: "v00001", Suffix: "shop"})
	if status != state.JobSucceeded || res.File != "v00001_shop-20261128-101500.sql.gz" {
		t.Fatalf("export = %s %+v %+v", status, apiErr, res)
	}
	call, _ := lastCall(e, mariadbDumpBin)
	if !slices.Contains(call.Argv, "--single-transaction") || call.Argv[len(call.Argv)-1] != "v00001_shop" {
		t.Errorf("argv = %q", call.Argv)
	}
	f, err := os.Open(filepath.Join(e.root, "srv/www/v00001", DumpsDir, res.File))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(gz); string(b) != "-- dump\n" {
		t.Errorf("export holds %q", b)
	}

	if status, apiErr, _ := run("db.export", DBArgs{VhostID: "v00001", Suffix: "shop"}); status != state.JobFailed || apiErr.Code != api.CodeConflict {
		t.Errorf("export over an existing file = %s %+v", status, apiErr)
	}

	e.host.Now = func() time.Time { return time.Date(2026, 11, 28, 10, 16, 0, 0, time.UTC) }
	e.run.OnFunc(func(argv []string) bool { return slices.Contains(argv, mariadbDumpBin) }).
		Fail("mariadb-dump: Got error: 1044: Access denied").Times(1)
	if status, apiErr, _ := run("db.export", DBArgs{VhostID: "v00001", Suffix: "shop"}); status != state.JobFailed || apiErr.Code != api.CodeInvalidArgument {
		t.Errorf("failed export = %s %+v", status, apiErr)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001", DumpsDir, "v00001_shop-20261128-101600.sql.gz")); !os.IsNotExist(err) {
		t.Errorf("an unfinished export was left behind: %v", err)
	}
}

func TestDumpsListAndBusyVhost(t *testing.T) {
	e, web, owner, run := dumpVhost(t)
	writeDump(t, e, "shop.sql", []byte("x"))
	writeDump(t, e, "notes.txt", []byte("x"))
	var dumps []DumpFile
	if err := web.Call(context.Background(), "db.dumps.list", owner, "", VhostIDArgs{VhostID: "v00001"}, &dumps); err != nil ||
		len(dumps) != 1 || dumps[0].Name != "shop.sql" {
		t.Errorf("db.dumps.list = %+v, %v", dumps, err)
	}

	e.host.mu.Lock()
	e.host.dumping = map[string]bool{"v00001": true}
	e.host.mu.Unlock()
	if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "shop.sql"}); status != state.JobFailed || apiErr.Code != api.CodeConflict {
		t.Errorf("a second import = %s %+v", status, apiErr)
	}
	if status, apiErr, _ := run("vhost.delete", VhostDeleteArgs{VhostID: "v00001", Confirm: "shop.example.com"}); status != state.JobFailed || apiErr.Code != api.CodeConflict {
		t.Errorf("deleting a vhost during an import = %s %+v", status, apiErr)
	}
}

func TestDBExportSkipsEventsWhenTheSchedulerIsDisabled(t *testing.T) {
	e, web, owner, _ := activeVhost(t)
	if err := web.Call(context.Background(), "db.create", owner, "", DBArgs{VhostID: "v00001", Suffix: "shop"}, nil); err != nil {
		t.Fatal(err)
	}
	e.host.FS.Owns = func(uint32, int) bool { return true }
	scheduler := schedulerIs(e, "OFF")
	for i, tc := range []struct {
		setting string
		events  bool
	}{{"OFF", true}, {"DISABLED", false}} {
		scheduler.Return(system.Result{Stdout: []byte(tc.setting + "\n")}, nil)
		e.host.Now = func() time.Time { return time.Date(2026, 11, 29, 1, i, 0, 0, time.UTC) }
		if v := runJob(t, web, "db.export", owner, DBArgs{VhostID: "v00001", Suffix: "shop"}); v.Status != state.JobSucceeded {
			t.Fatalf("export with the scheduler %s = %+v", tc.setting, v)
		}
		if call, _ := lastCall(e, mariadbDumpBin); slices.Contains(call.Argv, "--events") != tc.events {
			t.Errorf("with the scheduler %s, argv = %q", tc.setting, call.Argv)
		}
	}
}
