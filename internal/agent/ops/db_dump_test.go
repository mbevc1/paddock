package ops

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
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
	if !slices.Contains(call.Argv, "--single-transaction") || slices.Contains(call.Argv, "--events") || call.Argv[len(call.Argv)-1] != "v00001_shop" {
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

func TestDBImportReplace(t *testing.T) {
	e, _, _, run := dumpVhost(t)
	writeDump(t, e, "shop.sql", []byte("CREATE TABLE t (id int);\n"))
	dropAt := func() (drop, load int) {
		drop, load = -1, -1
		for i, c := range e.run.Calls() {
			if strings.Contains(string(c.Stdin), "DROP DATABASE IF EXISTS `v00001_shop`") {
				drop = i
			}
			if slices.Contains(c.Argv, "--one-database") {
				load = i
			}
		}
		return drop, load
	}

	if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "missing.sql", Replace: true}); status != state.JobFailed || apiErr.Code != api.CodeNotFound {
		t.Fatalf("import of a missing dump = %s %+v", status, apiErr)
	}
	if drop, _ := dropAt(); drop >= 0 {
		t.Error("a missing dump emptied the database")
	}

	if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "shop.sql"}); status != state.JobSucceeded {
		t.Fatalf("import = %s %+v", status, apiErr)
	}
	if drop, _ := dropAt(); drop >= 0 {
		t.Error("an import without Replace emptied the database")
	}

	mark := len(e.run.Calls())
	if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "shop.sql", Replace: true}); status != state.JobSucceeded {
		t.Fatalf("import with Replace = %s %+v", status, apiErr)
	}
	if drop, load := dropAt(); drop < 0 || load < drop {
		t.Errorf("Replace did not empty the database before loading the dump (drop %d, load %d)", drop, load)
	}
	for _, c := range e.run.Calls()[mark:] {
		if strings.Contains(string(c.Stdin), "GRANT") && strings.Contains(string(c.Stdin), "v00001\\_shop") {
			t.Errorf("Replace granted rights again: %q", c.Stdin)
		}
	}
}

func TestDBImportRefusedWhileTheQuotaIsEnforced(t *testing.T) {
	e, _, _, run := dumpVhost(t)
	writeDump(t, e, "shop.sql", []byte("x"))
	sv := vhostState(t, e)
	if err := e.store.SetQuotaState(context.Background(), sv.OwnerID, state.QuotaState{Enforced: true}); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: "shop.sql", Replace: true}); status != state.JobFailed || apiErr.Code != api.CodeLimitExceeded {
		t.Errorf("import while the quota is enforced = %s %+v", status, apiErr)
	}
	for _, c := range e.run.Calls()[mark:] {
		if strings.Contains(string(c.Stdin), "DROP DATABASE") || slices.Contains(c.Argv, mariadbBin) {
			t.Errorf("an import refused for the quota still ran %q", c.Argv)
		}
	}
}

// bzip2Dump is "CREATE TABLE t (id int);\n" compressed with bzip2 -9; Go can read bzip2 but
// not write it.
const bzip2Dump = "425a6839314159265359e6557f38000005df800010406000083a041400042104002000314c0013429a7a469a6688b6e53618abf44993e6aa1a4bf8bb9229c2848732abf9c0"

func zipped(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDBImportFormats(t *testing.T) {
	e, _, _, run := dumpVhost(t)
	const sql = "CREATE TABLE t (id int);\n"
	bz, err := hex.DecodeString(bzip2Dump)
	if err != nil {
		t.Fatal(err)
	}
	writeDump(t, e, "shop.sql.bz2", bz)
	writeDump(t, e, "shop.zip", zipped(t, map[string]string{"dump/shop.sql": sql, "README.txt": "notes"}))
	writeDump(t, e, "two.zip", zipped(t, map[string]string{"a.sql": sql, "b.sql": sql}))
	writeDump(t, e, "none.zip", zipped(t, map[string]string{"README.txt": "notes"}))
	writeDump(t, e, "fake.sql.bz2", []byte("not bzip2"))
	writeDump(t, e, "fake.zip", []byte("not a zip"))

	for _, file := range []string{"shop.sql.bz2", "shop.zip"} {
		if status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: file}); status != state.JobSucceeded {
			t.Fatalf("import %s = %s %+v", file, status, apiErr)
		}
		if call, _ := lastCall(e, mariadbBin); string(call.Stdin) != sql {
			t.Errorf("import %s sent %q", file, call.Stdin)
		}
	}

	mark := len(e.run.Calls())
	for file, want := range map[string]string{
		"two.zip":      "exactly one .sql file, this one holds 2",
		"none.zip":     "exactly one .sql file, this one holds 0",
		"fake.sql.bz2": "not a bzip2 file",
		"fake.zip":     "not a zip file",
	} {
		status, apiErr, _ := run("db.import", DBImportArgs{VhostID: "v00001", Suffix: "shop", File: file, Replace: true})
		if status != state.JobFailed || apiErr.Code != api.CodeInvalidArgument || !strings.Contains(apiErr.Message, want) {
			t.Errorf("import %s = %s %+v, want %q", file, status, apiErr, want)
		}
	}
	for _, c := range e.run.Calls()[mark:] {
		if strings.Contains(string(c.Stdin), "DROP DATABASE") {
			t.Error("an unreadable dump emptied the database")
		}
	}
}

func TestDBInfo(t *testing.T) {
	e, web, owner, _ := dumpVhost(t)
	e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "information_schema.schemata") }).
		Return(system.Result{Stdout: []byte("v00001_shop\tutf8mb4_unicode_ci\t12\t3145728\t2\t3\nv00001_gone\tlatin1_swedish_ci\t1\t9\t0\t0\n")}, nil)
	var got map[string]DatabaseInfo
	if err := web.Call(context.Background(), "db.info", owner, "", VhostIDArgs{VhostID: "v00001"}, &got); err != nil || len(got) != 1 ||
		got["v00001_shop"] != (DatabaseInfo{SizeBytes: 3145728, Tables: 12, Collation: "utf8mb4_unicode_ci", MyISAM: 2, UTF8MB3: 3}) {
		t.Errorf("db.info = %v, %v", got, err)
	}
}

func TestDBDumpsDelete(t *testing.T) {
	e, web, owner, _ := dumpVhost(t)
	writeDump(t, e, "old.sql.gz", []byte("x"))
	del := func(file string) error {
		return web.Call(context.Background(), "db.dumps.delete", owner, "", DumpArgs{VhostID: "v00001", File: file}, nil)
	}

	e.host.mu.Lock()
	e.host.dumping = map[string]bool{"v00001": true}
	e.host.mu.Unlock()
	if err := del("old.sql.gz"); api.AsError(err) == nil || api.AsError(err).Code != api.CodeConflict {
		t.Errorf("deleting during an import or export: %v", err)
	}
	e.host.mu.Lock()
	e.host.dumping = nil
	e.host.mu.Unlock()

	if err := del("old.sql.gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/www/v00001", DumpsDir, "old.sql.gz")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the dump is still there: %v", err)
	}
	for file, code := range map[string]api.Code{"old.sql.gz": api.CodeNotFound, "../x.sql": api.CodeInvalidArgument} {
		if err := del(file); api.AsError(err) == nil || api.AsError(err).Code != code {
			t.Errorf("deleting %s: %v, want %s", file, err, code)
		}
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	if err := web.Call(context.Background(), "db.dumps.delete", other, "", DumpArgs{VhostID: "v00001", File: "x.sql"}, nil); api.AsError(err) == nil || api.AsError(err).Code != api.CodeNotFound {
		t.Errorf("another owner deleting: %v", err)
	}
}

func TestDBUserConnections(t *testing.T) {
	e, web, owner, _ := dumpVhost(t)
	e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "information_schema.processlist") }).
		Return(system.Result{Stdout: []byte("v00001\t20\t4\nv00001_gone\t5\t1\n")}, nil)
	var got map[string]Connections
	if err := web.Call(context.Background(), "dbuser.connections", owner, "", VhostIDArgs{VhostID: "v00001"}, &got); err != nil ||
		len(got) != 1 || got["v00001"] != (Connections{Open: 4, Limit: 20}) {
		t.Errorf("dbuser.connections = %v, %v", got, err)
	}
}

func TestDBDumpsOpen(t *testing.T) {
	e, web, owner, _ := dumpVhost(t)
	writeDump(t, e, "shop.sql.gz", []byte("dump bytes"))
	var meta DumpFile
	f, err := web.CallFile(context.Background(), "db.dumps.open", owner, "", DumpArgs{VhostID: "v00001", File: "shop.sql.gz"}, &meta)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("x")); err == nil {
		t.Error("the file handed over is writable")
	}
	b, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(b) != "dump bytes" || meta.Name != "shop.sql.gz" || meta.Size != 10 || meta.ModTime.IsZero() {
		t.Errorf("db.dumps.open = %q, %v, %+v", b, err, meta)
	}
	for file, code := range map[string]api.Code{"gone.sql": api.CodeNotFound, "../x.sql": api.CodeInvalidArgument} {
		if _, err := web.CallFile(context.Background(), "db.dumps.open", owner, "", DumpArgs{VhostID: "v00001", File: file}, nil); api.AsError(err) == nil || api.AsError(err).Code != code {
			t.Errorf("opening %s: %v, want %s", file, err, code)
		}
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	if _, err := web.CallFile(context.Background(), "db.dumps.open", other, "", DumpArgs{VhostID: "v00001", File: "shop.sql.gz"}, nil); api.AsError(err) == nil || api.AsError(err).Code != api.CodeNotFound {
		t.Errorf("another owner opening: %v", err)
	}
}
