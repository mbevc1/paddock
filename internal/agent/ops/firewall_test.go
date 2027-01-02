package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/render"
)

func TestReconcileLoadsTheFirewallRules(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	path := filepath.Join(e.root, render.NFTablesPath)
	// loads counts the rule checks and reloads since call mark, and says whether each check came first.
	loads := func(mark int) (checks, reloads int, ordered bool) {
		t.Helper()
		ordered = true
		for _, c := range e.run.Calls()[mark:] {
			switch strings.Join(c.Argv, " ") {
			case "/usr/sbin/nft -c -f " + render.NFTablesPath:
				checks++
			case "/usr/bin/systemctl reload-or-restart paddock-nft.service":
				reloads++
				ordered = ordered && checks >= reloads
			}
		}
		return checks, reloads, ordered
	}
	reconcile := func() (ReconcileResult, error) {
		var res ReconcileResult
		err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res)
		return res, err
	}

	mark := len(e.run.Calls())
	res, err := reconcile()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Changed, render.NFTablesPath) {
		t.Errorf("changed = %v", res.Changed)
	}
	if data, _ := os.ReadFile(path); string(data) != string(render.NFTables(nil, nil).Data) {
		t.Errorf("rules = %q", data)
	}
	if checks, reloads, ordered := loads(mark); checks != 1 || reloads != 1 || !ordered {
		t.Errorf("%d checks and %d reloads, check first %v; want one of each", checks, reloads, ordered)
	}

	mark = len(e.run.Calls())
	if res, err := reconcile(); err != nil || slices.Contains(res.Changed, render.NFTablesPath) {
		t.Errorf("unchanged rules: changed %v, %v", res.Changed, err)
	}
	if checks, reloads, _ := loads(mark); checks != 0 || reloads != 0 {
		t.Errorf("unchanged rules were loaded again: %d checks, %d reloads", checks, reloads)
	}

	const old = "table inet paddock\ndelete table inet paddock\n"
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/sbin/nft", "-c").Fail("syntax error").Times(1)
	mark = len(e.run.Calls())
	if _, err := reconcile(); err == nil || !strings.Contains(err.Error(), "checking the firewall rules") {
		t.Errorf("rules that fail their check = %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != old {
		t.Errorf("rules that fail their check were kept: %q", data)
	}
	if _, reloads, _ := loads(mark); reloads != 0 {
		t.Errorf("rules that fail their check were loaded %d times", reloads)
	}

	e.run.On("/usr/bin/systemctl", "reload-or-restart", "paddock-nft.service").Fail("Job failed").Times(1)
	mark = len(e.run.Calls())
	if _, err := reconcile(); err == nil || !strings.Contains(err.Error(), "loading the firewall rules") {
		t.Errorf("rules that fail to load = %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != old {
		t.Errorf("rules that fail to load were kept: %q", data)
	}
	if _, reloads, _ := loads(mark); reloads != 2 {
		t.Errorf("%d reloads after a failed load, want the previous rules loaded again", reloads)
	}
}
