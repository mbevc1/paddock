package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

func ptr[T any](v T) *T { return &v }

// adminSession enrolls admin 1 and opens their window, so later calls need no code.
func adminSession(t *testing.T, e *env, web *agent.Client) *api.Actor {
	t.Helper()
	ctx := context.Background()
	var enrolled TOTPEnrollment
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 1, Username: "admin"}, &enrolled); err != nil {
		t.Fatal(err)
	}
	code := auth.TOTPCode(secretFromURI(t, enrolled.TOTPURI), auth.TOTPStep(e.now))
	if err := web.Call(ctx, "admin.totp.verify", nil, "", TOTPVerifyArgs{UserID: 1, Code: code}, nil); err != nil {
		t.Fatal(err)
	}
	return &api.Actor{UserID: 1, Role: api.RoleAdmin}
}

func TestOwnerOperations(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)

	var created OwnerCreated
	args := OwnerCreateArgs{Name: "Acme Ltd", Limits: LimitsArgs{MaxVhosts: ptr(1), PHPVersions: ptr([]string{"8.3"})}}
	if err := web.Call(ctx, "owner.create", admin, "", args, &created); err != nil {
		t.Fatal(err)
	}
	l, err := e.store.GetLimits(ctx, created.OwnerID)
	if err != nil || l.MaxVhosts != 1 || l.DiskMB != 10240 || len(l.PHPVersions) != 1 {
		t.Errorf("limits = %+v, %v", l, err)
	}
	wantCode(t, web.Call(ctx, "owner.create", admin, "", args, nil), api.CodeConflict)

	for name, bad := range map[string]OwnerCreateArgs{
		"empty name":      {Name: ""},
		"control in name": {Name: "a\nb"},
		"negative vhosts": {Name: "x", Limits: LimitsArgs{MaxVhosts: ptr(-1)}},
		"zero memory":     {Name: "x", Limits: LimitsArgs{MemoryMaxMB: ptr(0)}},
		"unknown PHP":     {Name: "x", Limits: LimitsArgs{PHPVersions: ptr([]string{"7.4"})}},
		"duplicate PHP":   {Name: "x", Limits: LimitsArgs{PHPVersions: ptr([]string{"8.3", "8.3"})}},
		"huge disk":       {Name: "x", Limits: LimitsArgs{DiskMB: ptr(1 << 31)}},
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, web.Call(ctx, "owner.create", admin, "", bad, nil), api.CodeInvalidArgument)
		})
	}
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: created.OwnerID}
	wantCode(t, web.Call(ctx, "owner.create", owner, "", OwnerCreateArgs{Name: "Mine"}, nil), api.CodeForbidden)

	set := OwnerLimitsArgs{OwnerID: created.OwnerID, Limits: LimitsArgs{MaxDatabases: ptr(3)}}
	if err := web.Call(ctx, "owner.limits.set", admin, "", set, nil); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.store.GetLimits(ctx, created.OwnerID); l.MaxDatabases != 3 || l.MaxVhosts != 1 {
		t.Errorf("partial limits update = %+v", l)
	}
	wantCode(t, web.Call(ctx, "owner.limits.set", admin, "", OwnerLimitsArgs{OwnerID: 999}, nil), api.CodeNotFound)

	if err := web.Call(ctx, "owner.update", admin, "", OwnerUpdateArgs{OwnerID: created.OwnerID, Name: "Acme Group"}, nil); err != nil {
		t.Fatal(err)
	}

	if err := e.store.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateVhost(ctx, created.OwnerID, "8.3", "a.example.com", nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "owner.delete", admin, "", OwnerIDArgs(created), nil), api.CodeConflict)

	var other OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Empty"}, &other); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "owner.delete", admin, "", OwnerIDArgs(other), nil); err != nil {
		t.Errorf("delete owner without vhosts: %v", err)
	}
}

// TestLimitExceededReachesCaller checks that a quota failure in the state store arrives as
// limit_exceeded with the limit in the message, for every counted resource.
func TestLimitExceededReachesCaller(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := state.DefaultLimits()
	l.MaxVhosts, l.MaxDatabases, l.MaxAccessAccounts = 1, 1, 1
	o, err := e.store.CreateOwner(ctx, "acme", l)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := e.store.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateDatabase(ctx, v.N, "v00001_a"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateAccessAccount(ctx, v.N, "v00001"); err != nil {
		t.Fatal(err)
	}
	e.reg.Register(agent.Op{Name: "test.consume", Class: agent.ClassOwner, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[struct {
			What string `json:"what"`
		}](c)
		if err != nil {
			return nil, err
		}
		switch args.What {
		case "vhost":
			_, err = e.store.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil)
		case "database":
			err = e.store.CreateDatabase(ctx, v.N, "v00001_b")
		case "access":
			err = e.store.CreateAccessAccount(ctx, v.N, "v00001_b")
		}
		return nil, err
	}})
	web := e.client(webUID)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: o.ID}
	for what, want := range map[string]string{
		"vhost":    "vhost limit reached (1)",
		"database": "database limit reached (1)",
		"access":   "access account limit reached (1)",
	} {
		err := web.Call(ctx, "test.consume", owner, "", map[string]string{"what": what}, nil)
		wantCode(t, err, api.CodeLimitExceeded)
		if apiErr := api.AsError(err); apiErr == nil || apiErr.Message != want {
			t.Errorf("%s: message = %v, want %q", what, err, want)
		}
	}
}

func TestOwnerConnectionLimitReachesExistingDBUsers(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "information_schema.processlist") }).
		Return(system.Result{Stdout: []byte("v00001\t20\t2\n")}, nil)
	altered := func(mark int) []string {
		var out []string
		for _, c := range e.run.Calls()[mark:] {
			if strings.HasPrefix(string(c.Stdin), "ALTER USER") {
				out = append(out, strings.TrimSpace(string(c.Stdin)))
			}
		}
		return out
	}
	set := func(limits LimitsArgs) error {
		return web.Call(ctx, "owner.limits.set", admin, "", OwnerLimitsArgs{OwnerID: owner.OwnerID, Limits: limits}, nil)
	}

	mark := len(e.run.Calls())
	if err := set(LimitsArgs{MaxDatabases: ptr(4)}); err != nil {
		t.Fatal(err)
	}
	if got := e.run.Commands()[mark:]; len(got) != 0 {
		t.Errorf("a limit kept only in state.db ran %q", got)
	}

	mark = len(e.run.Calls())
	if err := set(LimitsArgs{MaxUserConnections: ptr(30)}); err != nil {
		t.Fatal(err)
	}
	if got := altered(mark); !slices.Equal(got, []string{"ALTER USER 'v00001'@'localhost' WITH MAX_USER_CONNECTIONS 30;"}) {
		t.Errorf("raising the connection limit ran %q", got)
	}

	e.run.OnCall(func(c system.Call) bool { return strings.HasPrefix(string(c.Stdin), "ALTER USER") }).
		Return(system.Result{}, errors.New("server has gone away"))
	err := set(LimitsArgs{MaxUserConnections: ptr(40)})
	wantCode(t, err, api.CodeApplyFailed)
	if err == nil || !strings.Contains(err.Error(), "v00001") {
		t.Errorf("the failure does not name the vhost: %v", err)
	}
	if l, _ := e.store.GetLimits(ctx, owner.OwnerID); l.MaxUserConnections != 40 {
		t.Errorf("limits not saved when applying them failed: %+v", l)
	}
}

func TestOwnerLimitsReachRunningVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	set := func(limits LimitsArgs) []string {
		t.Helper()
		mark := len(e.run.Calls())
		if err := web.Call(ctx, "owner.limits.set", admin, "", OwnerLimitsArgs{OwnerID: owner.OwnerID, Limits: limits}, nil); err != nil {
			t.Fatal(err)
		}
		return e.run.Commands()[mark:]
	}
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(e.root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	slice := fmt.Sprintf("etc/systemd/system/paddock-owner-%d.slice", owner.OwnerID)

	cmds := set(LimitsArgs{MemoryMaxMB: ptr(1536), CPUQuotaPct: ptr(150), TasksMax: ptr(300)})
	if got := read(slice); !strings.Contains(got, "MemoryMax=1536M") || !strings.Contains(got, "CPUQuota=150%") || !strings.Contains(got, "TasksMax=300") {
		t.Errorf("owner slice after the change:\n%s", got)
	}
	if !slices.Contains(cmds, "/usr/bin/systemctl daemon-reload") {
		t.Errorf("the new slice was not loaded: %q", cmds)
	}

	cmds = set(LimitsArgs{PMMaxChildren: ptr(4)})
	if got := read("etc/paddock/fpm/v00001.conf"); !strings.Contains(got, "pm.max_children = 4") {
		t.Errorf("FPM pool after the change:\n%s", got)
	}
	if !slices.Contains(cmds, "/usr/bin/systemctl reload paddock-php83-fpm@v00001.service") {
		t.Errorf("FPM was not reloaded: %q", cmds)
	}
	for _, c := range cmds {
		if strings.Contains(c, "restart") || strings.Contains(c, "paddock-php83-fpm@.service") {
			t.Errorf("an owner's limit change ran %q", c)
		}
	}

	cmds = set(LimitsArgs{DiskMB: ptr(20480)})
	if !slices.Contains(cmds, "/usr/sbin/xfs_quota -x -c limit -p bhard=20480m 1 /srv/www") {
		t.Errorf("the new disk limit was not set: %q", cmds)
	}

	e.run.OnCall(func(c system.Call) bool { return slices.Contains(c.Argv, xfsReport) }).
		Return(system.Result{Stdout: []byte("#1  2097152  0  20971520  00 [--------]\n")}, nil)
	cmds = set(LimitsArgs{DiskMB: ptr(1024)})
	if !slices.Contains(cmds, "/usr/sbin/xfs_quota -x -c limit -p bhard=2097152k 1 /srv/www") ||
		slices.Contains(cmds, "/usr/sbin/xfs_quota -x -c limit -p bhard=1024m 1 /srv/www") {
		t.Errorf("a disk limit below current use did not freeze the vhost: %q", cmds)
	}
	if q, _ := e.store.GetQuotaState(ctx, owner.OwnerID); !q.Enforced {
		t.Error("the owner is not marked over their disk limit")
	}
}
