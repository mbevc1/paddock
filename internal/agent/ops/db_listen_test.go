package ops

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// fakeFirewall makes firewall-cmd remember rich rules per configuration, runtime or permanent.
func fakeFirewall(e *env) map[string]bool {
	rules := map[string]bool{}
	key := func(argv []string, flag string) (string, bool) {
		if argv[0] != firewallCmd {
			return "", false
		}
		scope := "runtime "
		for _, a := range argv[1:] {
			if a == "--permanent" {
				scope = "permanent "
			} else if rule, ok := strings.CutPrefix(a, flag); ok {
				return scope + rule, true
			}
		}
		return "", false
	}
	e.run.OnFunc(func(argv []string) bool {
		if k, ok := key(argv, "--add-rich-rule="); ok {
			rules[k] = true
		}
		if k, ok := key(argv, "--remove-rich-rule="); ok {
			delete(rules, k)
		}
		return false
	})
	e.run.OnFunc(func(argv []string) bool {
		k, ok := key(argv, "--query-rich-rule=")
		return ok && !rules[k]
	}).Fail("no")
	return rules
}

// rule is the firewalld rule that opens 10.8.0.5, the tests' listen address, to network.
func rule(network string) string {
	return `rule family="ipv4" source address="` + network + `" destination address="10.8.0.5" port port="3306" protocol="tcp" accept`
}

func restarts(e *env, mark int) int {
	n := 0
	for _, c := range e.run.Calls()[mark:] {
		if slices.Equal(c.Argv, []string{"/usr/bin/systemctl", "restart", mariadbUnit}) {
			n++
		}
	}
	return n
}

func TestDBListenSet(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	fw := fakeFirewall(e)
	root := e.client(0)
	file := filepath.Join(e.root, render.DBListenPath)
	set := func(addrs ...state.DBListenAddress) (DBListenResult, error) {
		t.Helper()
		var res DBListenResult
		err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: addrs}, &res)
		return res, err
	}
	wantRules := func(rules ...string) {
		t.Helper()
		var want []string
		for _, r := range rules {
			want = append(want, "runtime "+r, "permanent "+r)
		}
		var got []string
		for k := range fw {
			got = append(got, k)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("firewall rules = %q, want %q", got, want)
		}
	}

	mark := len(e.run.Calls())
	res, err := set(state.DBListenAddress{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", " 10.9.0.0/16 ", "10.8.0.0/24"}})
	if err != nil || !res.Restarted || restarts(e, mark) != 1 {
		t.Fatalf("first address = %+v, %v; %d restarts", res, err, restarts(e, mark))
	}
	if data, err := os.ReadFile(file); err != nil || !strings.HasSuffix(string(data), "bind-address=127.0.0.1,10.8.0.5\n") {
		t.Errorf("option file = %q, %v", data, err)
	}
	wantRules(rule("10.8.0.0/24"), rule("10.9.0.0/16"))
	var view DBListenView
	if err := root.Call(ctx, "db.listen.get", nil, "", struct{}{}, &view); err != nil ||
		!reflect.DeepEqual(view.Addresses, []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "10.9.0.0/16"}}}) {
		t.Errorf("db.listen.get = %+v, %v", view, err)
	}

	if _, err := set(state.DBListenAddress{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "192.168.100.100"}}); err != nil {
		t.Fatalf("a single source address: %v", err)
	}
	if got, _ := e.store.DBListen(ctx); len(got) != 1 || !slices.Equal(got[0].Networks, []string{"10.8.0.0/24", "192.168.100.100/32"}) {
		t.Errorf("a single source address was saved as %v", got)
	}
	wantRules(rule("10.8.0.0/24"), rule("192.168.100.100/32"))

	mark = len(e.run.Calls())
	if res, err := set(state.DBListenAddress{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}); err != nil || res.Restarted || restarts(e, mark) != 0 {
		t.Errorf("changing only the networks = %+v, %v; %d restarts", res, err, restarts(e, mark))
	}
	wantRules(rule("10.8.0.0/24"))

	disabled := state.DBListenAddress{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}, Disabled: true}
	mark = len(e.run.Calls())
	if res, err := set(disabled); err != nil || !res.Restarted || restarts(e, mark) != 1 {
		t.Errorf("disabling the address = %+v, %v; %d restarts", res, err, restarts(e, mark))
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("a disabled address kept the option file")
	}
	wantRules()
	if got, _ := e.store.DBListen(ctx); !reflect.DeepEqual(got, []state.DBListenAddress{disabled}) {
		t.Errorf("state with the address disabled = %v", got)
	}
	disabled.Disabled = false
	mark = len(e.run.Calls())
	if res, err := set(disabled); err != nil || !res.Restarted || restarts(e, mark) != 1 {
		t.Errorf("enabling the address again = %+v, %v", res, err)
	}
	wantRules(rule("10.8.0.0/24"))

	mark = len(e.run.Calls())
	if res, err := set(); err != nil || !res.Restarted || restarts(e, mark) != 1 {
		t.Errorf("removing every address = %+v, %v", res, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the option file outlived the last listen address")
	}
	wantRules()

	for _, bad := range [][]state.DBListenAddress{
		{{Address: "0.0.0.0", Networks: []string{"10.8.0.0/24"}}},
		{{Address: "10.8.0.5"}},
		{{Address: "10.8.0.5", Networks: []string{"0.0.0.0/0"}}},
		{{Address: "10.8.0.5", Networks: []string{`10.8.0.0/24" accept rule family="ipv4`}}},
		{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}, {Address: "10.8.0.5", Networks: []string{"10.9.0.0/16"}}},
	} {
		_, err := set(bad...)
		wantCode(t, err, api.CodeInvalidArgument)
	}
	wantCode(t, web.Call(ctx, "db.listen.set", owner, "", DBListenArgs{}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "db.listen.get", owner, "", struct{}{}, nil), api.CodeForbidden)
}

func TestDBListenRefusesNetworkAccounts(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	fw := fakeFirewall(e)
	e.run.OnCall(stdinHas("mysql.global_priv WHERE Host NOT IN")).Return(system.Result{Stdout: []byte("root\t%\n\tweb2.example.com\n")}, nil)
	mark := len(e.run.Calls())
	err := e.client(0).Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}}, nil)
	wantCode(t, err, api.CodeConflict)
	if err == nil || !strings.Contains(err.Error(), "'root'@'%'") || !strings.Contains(err.Error(), "''@'web2.example.com'") {
		t.Errorf("error = %v", err)
	}
	if len(fw) != 0 || restarts(e, mark) != 0 {
		t.Errorf("a refused change touched the firewall %v or restarted MariaDB", fw)
	}
}

func TestDBListenRollsBackAFailedRestart(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	fw := fakeFirewall(e)
	root := e.client(0)
	file := filepath.Join(e.root, render.DBListenPath)
	first := state.DBListenAddress{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}
	if err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{first}}, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(file)

	e.run.On("/usr/bin/systemctl", "restart", mariadbUnit).Fail("Job for mariadb.service failed").Times(1)
	mark := len(e.run.Calls())
	second := state.DBListenAddress{Address: "192.168.1.20", Networks: []string{"192.168.1.0/24"}}
	err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{second}}, nil)
	wantCode(t, err, api.CodeApplyFailed)
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Errorf("option file after a failed restart = %q, want %q", after, before)
	}
	if restarts(e, mark) != 2 {
		t.Errorf("%d restarts, want the failed one and one with the old file", restarts(e, mark))
	}
	if !fw["runtime "+rule("10.8.0.0/24")] || !fw["permanent "+rule("10.8.0.0/24")] || len(fw) != 2 {
		t.Errorf("firewall after a failed restart = %v", fw)
	}
	if got, _ := e.store.DBListen(ctx); !reflect.DeepEqual(got, []state.DBListenAddress{first}) {
		t.Errorf("state after a failed restart = %v", got)
	}
}

func TestReconcileRestoresDBListen(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	fw := fakeFirewall(e)
	if err := e.store.SetDBListen(ctx, []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	var res ReconcileResult
	if err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Changed, render.DBListenPath) || len(res.Errors) != 0 {
		t.Errorf("reconcile = %+v", res)
	}
	if data, _ := os.ReadFile(filepath.Join(e.root, render.DBListenPath)); !strings.HasSuffix(string(data), "bind-address=127.0.0.1,10.8.0.5\n") {
		t.Errorf("option file = %q", data)
	}
	if !fw["runtime "+rule("10.8.0.0/24")] || !fw["permanent "+rule("10.8.0.0/24")] {
		t.Errorf("firewall = %v", fw)
	}
	if restarts(e, mark) != 0 {
		t.Error("reconcile restarted MariaDB")
	}
}
