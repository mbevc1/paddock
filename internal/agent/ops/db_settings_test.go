package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/system"
)

func settingsEnv(t *testing.T) (*env, int) {
	t.Helper()
	e, _, _, mark := activeVhost(t)
	e.host.MemTotal = func() (uint64, error) { return 8 << 30, nil }
	e.run.OnCall(stdinHas("SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_buffer_pool_size'")).Return(system.Result{Stdout: []byte(
		"innodb_buffer_pool_size\t134217728\nmax_connections\t151\nmax_allowed_packet\t16777216\nwait_timeout\t28800\n" +
			"slow_query_log\tOFF\nlong_query_time\t10.000000\n")}, nil)
	return e, mark
}

func sqlSent(e *env, from int) []string {
	var out []string
	for _, c := range e.run.Calls()[from:] {
		if c.Argv[0] == "/usr/bin/mariadb" {
			out = append(out, strings.TrimSpace(string(c.Stdin)))
		}
	}
	return out
}

func TestDBSettings(t *testing.T) {
	ctx := context.Background()
	e, _ := settingsEnv(t)
	if err := e.store.CreateDBUser(ctx, 1, "v00001_ro", "read"); err != nil {
		t.Fatal(err)
	}
	var v DBSettingsView
	if err := e.client(0).Call(ctx, "db.server.settings", nil, "", struct{}{}, &v); err != nil {
		t.Fatal(err)
	}
	if v.RAMBytes != 8<<30 || v.SuggestedBufferPool != 2<<30 || v.OwnerConnections != 40 || v.Owner != "acme" || len(v.Settings) != 6 {
		t.Errorf("view = %+v", v)
	}
	bp, lqt := v.Settings[0], v.Settings[5]
	if bp.Name != "innodb_buffer_pool_size" || bp.Current != "134217728" || bp.Max != 6<<30 || bp.Saved != "" {
		t.Errorf("buffer pool = %+v", bp)
	}
	if lqt.Name != "long_query_time" || lqt.Current != "10" {
		t.Errorf("long_query_time = %+v", lqt)
	}
}

func TestDBSet(t *testing.T) {
	ctx := context.Background()
	e, mark := settingsEnv(t)
	root := e.client(0)
	file := filepath.Join(e.root, render.DBTuningPath)
	for _, a := range []DBSetArgs{{"max_connections", "300"}, {"slow_query_log", "on"}} {
		if err := root.Call(ctx, "db.server.set", nil, "", a, nil); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(file)
	if err != nil || !strings.HasSuffix(string(data), "[mysqld]\nmax_connections=300\nslow_query_log=ON\n") {
		t.Errorf("option file = %q, %v", data, err)
	}
	if got := sqlSent(e, mark); !slices.Contains(got, "SET GLOBAL max_connections = 300;") || !slices.Contains(got, "SET GLOBAL slow_query_log = ON;") {
		t.Errorf("SQL = %q", got)
	}
	if saved, _ := e.store.DBSettings(ctx); saved["max_connections"] != "300" || saved["slow_query_log"] != "ON" {
		t.Errorf("state = %v", saved)
	}

	wantCode(t, root.Call(ctx, "db.server.set", nil, "", DBSetArgs{"bind_address", "0.0.0.0"}, nil), api.CodeInvalidArgument)
	wantCode(t, root.Call(ctx, "db.server.set", nil, "", DBSetArgs{"max_connections", "3; DROP DATABASE x"}, nil), api.CodeInvalidArgument)
	wantCode(t, root.Call(ctx, "db.server.set", nil, "", DBSetArgs{"innodb_buffer_pool_size", "8589934592"}, nil), api.CodeInvalidArgument)

	e.run.OnCall(stdinHas("SET GLOBAL wait_timeout")).Fail("ERROR 1238 (HY000): Variable is read only")
	wantCode(t, root.Call(ctx, "db.server.set", nil, "", DBSetArgs{"wait_timeout", "600"}, nil), api.CodeApplyFailed)
	if after, _ := os.ReadFile(file); string(after) != string(data) {
		t.Errorf("a refused value stayed in the option file:\n%s", after)
	}
	if saved, _ := e.store.DBSettings(ctx); saved["wait_timeout"] != "" {
		t.Error("a refused value was saved")
	}

	for _, name := range []string{"max_connections", "slow_query_log"} {
		if err := root.Call(ctx, "db.server.set", nil, "", DBSetArgs{Name: name}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := sqlSent(e, mark); !slices.Contains(got, "SET GLOBAL slow_query_log = DEFAULT;") {
		t.Errorf("reset SQL = %q", got)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the option file outlived its last setting")
	}
}

func TestReconcileWritesDBTuning(t *testing.T) {
	ctx := context.Background()
	e, _ := settingsEnv(t)
	if err := e.store.SetDBSetting(ctx, "max_connections", "300"); err != nil {
		t.Fatal(err)
	}
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Changed, render.DBTuningPath) {
		t.Errorf("changed = %v", res.Changed)
	}
	if data, _ := os.ReadFile(filepath.Join(e.root, render.DBTuningPath)); !strings.HasSuffix(string(data), "max_connections=300\n") {
		t.Errorf("option file = %q", data)
	}
}

func TestDBSettingsAreForAdmins(t *testing.T) {
	ctx := context.Background()
	_, web, owner, _ := activeVhost(t)
	wantCode(t, web.Call(ctx, "db.server.settings", owner, "", struct{}{}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "db.server.set", owner, "", DBSetArgs{"max_connections", "300"}, nil), api.CodeForbidden)
}
