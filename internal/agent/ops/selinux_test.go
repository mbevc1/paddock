package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReconcileLetsSitesReachMailPorts(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	boolean := filepath.Join(e.root, sendmailBoolean)
	reconcile := func() (ReconcileResult, error) {
		var res ReconcileResult
		err := e.client(0).Call(ctx, "reconcile.run", nil, "", struct{}{}, &res)
		return res, err
	}
	sets := func(mark int) int {
		n := 0
		for _, c := range e.run.Calls()[mark:] {
			if strings.Join(c.Argv, " ") == "/usr/sbin/setsebool -P httpd_can_sendmail on" {
				n++
			}
		}
		return n
	}

	// Without SELinux there is no boolean to set.
	mark := len(e.run.Calls())
	if _, err := reconcile(); err != nil {
		t.Fatal(err)
	}
	if n := sets(mark); n != 0 {
		t.Errorf("set the boolean %d times without SELinux", n)
	}

	if err := os.MkdirAll(filepath.Dir(boolean), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boolean, []byte("0 0"), 0o644); err != nil {
		t.Fatal(err)
	}
	mark = len(e.run.Calls())
	res, err := reconcile()
	if err != nil {
		t.Fatal(err)
	}
	if n := sets(mark); n != 1 || !slices.Contains(res.Changed, "SELinux boolean httpd_can_sendmail") {
		t.Errorf("an off boolean: %d sets, changed %v", n, res.Changed)
	}

	if err := os.WriteFile(boolean, []byte("1 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	mark = len(e.run.Calls())
	if _, err := reconcile(); err != nil {
		t.Fatal(err)
	}
	if n := sets(mark); n != 0 {
		t.Errorf("an on boolean was set again %d times", n)
	}

	if err := os.WriteFile(boolean, []byte("0 0"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/sbin/setsebool").Fail("Could not change policy booleans").Times(1)
	if _, err := reconcile(); err == nil || !strings.Contains(err.Error(), "httpd_can_sendmail") {
		t.Errorf("a failed set = %v", err)
	}
}
