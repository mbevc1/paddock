package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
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
	if n := sets(mark); n != 1 || !slices.Contains(res.Changed, "SELinux boolean httpd_can_sendmail on") {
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

func TestMailPortsSwitch(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	root := e.client(0)
	boolean := filepath.Join(e.root, sendmailBoolean)
	if err := os.MkdirAll(filepath.Dir(boolean), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boolean, []byte("1 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	var v MailPortsView
	if err := root.Call(ctx, "mail.ports.get", nil, "", struct{}{}, &v); err != nil || !v.Enabled || !v.SELinux || !v.Current {
		t.Errorf("default view = %+v, %v", v, err)
	}
	wantCode(t, web.Call(ctx, "mail.ports.get", owner, "", struct{}{}, nil), api.CodeForbidden)

	mark := len(e.run.Calls())
	if err := root.Await(ctx, "mail.ports.set", nil, "", MailPortsArgs{Enabled: false}, nil); err != nil {
		t.Fatal(err)
	}
	var argvs []string
	for _, c := range e.run.Calls()[mark:] {
		argvs = append(argvs, strings.Join(c.Argv, " "))
	}
	if !slices.Contains(argvs, "/usr/sbin/setsebool -P httpd_can_sendmail off") {
		t.Errorf("turning it off ran %v", argvs)
	}
	if on, _ := e.store.SitesMailPorts(ctx); on {
		t.Error("the setting stayed on")
	}

	// Reconcile holds the boolean to the setting: off now, so an on boolean is turned off.
	mark = len(e.run.Calls())
	var res ReconcileResult
	if err := root.Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	argvs = nil
	for _, c := range e.run.Calls()[mark:] {
		argvs = append(argvs, strings.Join(c.Argv, " "))
	}
	if !slices.Contains(argvs, "/usr/sbin/setsebool -P httpd_can_sendmail off") || !slices.Contains(res.Changed, "SELinux boolean httpd_can_sendmail off") {
		t.Errorf("reconcile with the switch off: ran %v, changed %v", argvs, res.Changed)
	}
	if err := os.WriteFile(boolean, []byte("0 0"), 0o644); err != nil {
		t.Fatal(err)
	}
	mark = len(e.run.Calls())
	if err := root.Call(ctx, "reconcile.run", nil, "", struct{}{}, &res); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == "/usr/sbin/setsebool" {
			t.Errorf("an off boolean that should be off was set: %v", c.Argv)
		}
	}
}
