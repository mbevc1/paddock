package ops

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// loginEnv is an active vhost v00001 on a server with phpMyAdmin enabled.
func loginEnv(t *testing.T) (*env, *agent.Client, *api.Actor) {
	t.Helper()
	e, web, owner, _ := activeVhost(t)
	if err := e.store.SetPMASite(context.Background(), true, "db.panel.example.com", "panel.example.com", "8.4"); err != nil {
		t.Fatal(err)
	}
	return e, web, owner
}

func login(t *testing.T, web *agent.Client, owner *api.Actor) PMALogin {
	t.Helper()
	var l PMALogin
	if err := web.Call(context.Background(), "pma.login", owner, "", VhostIDArgs{VhostID: "v00001"}, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

// allSQL joins the statements sent to MariaDB after mark.
func allSQL(e *env, mark int) string { return strings.Join(sqlSince(e, mark), "") }

func pmaUsers(t *testing.T, e *env) []string {
	t.Helper()
	users, err := e.store.ListPMAUsers(context.Background(), 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range users {
		names = append(names, u.Name)
	}
	return names
}

func TestPMALogin(t *testing.T) {
	ctx := context.Background()
	e, web, owner := loginEnv(t)
	var avail PMAAvailable
	if err := web.Call(ctx, "pma.available", owner, "", struct{}{}, &avail); err != nil {
		t.Fatal(err)
	}
	if !avail.Enabled || avail.Hostname != "db.panel.example.com" {
		t.Errorf("available = %+v", avail)
	}

	mark := len(e.run.Calls())
	l := login(t, web, owner)
	if !regexp.MustCompile(`^pma_[0-9a-f]{12}$`).MatchString(l.User) || len(l.Password) != 24 ||
		l.Hostname != "db.panel.example.com" || !l.ExpiresAt.Equal(e.now.Add(2*time.Hour)) {
		t.Fatalf("login = %+v", l)
	}
	limits, err := e.store.GetLimits(ctx, owner.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	sql := allSQL(e, mark)
	for _, want := range []string{
		"CREATE USER '" + l.User + "'@'localhost' IDENTIFIED BY '" + l.Password + "' WITH MAX_USER_CONNECTIONS " + strconv.Itoa(limits.MaxUserConnections),
		"GRANT ALL PRIVILEGES ON `v00001\\_%`.* TO '" + l.User + "'@'localhost'",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL lacks %q:\n%s", want, sql)
		}
	}
	if strings.Contains(sql, "REVOKE") {
		t.Errorf("writes revoked under the disk limit:\n%s", sql)
	}
	if got := pmaUsers(t, e); !slices.Equal(got, []string{l.User}) {
		t.Errorf("recorded = %v", got)
	}
	entries, err := e.store.ListAudit(ctx, 0, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range entries {
		if strings.Contains(a.Args, l.Password) || strings.Contains(a.Result, l.Password) {
			t.Errorf("audit holds the password: %+v", a)
		}
	}
}

func TestPMALoginOverDiskLimitRevokesWrites(t *testing.T) {
	e, web, owner := loginEnv(t)
	if err := e.store.SetQuotaState(context.Background(), owner.OwnerID, state.QuotaState{Warned: true, Enforced: true}); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	l := login(t, web, owner)
	if want := "REVOKE INSERT, UPDATE, CREATE ON `v00001\\_%`.* FROM '" + l.User + "'@'localhost'"; !strings.Contains(allSQL(e, mark), want) {
		t.Errorf("SQL lacks %q", want)
	}
}

func TestPMALoginRefusals(t *testing.T) {
	ctx := context.Background()
	e, web, owner := loginEnv(t)
	call := func(actor *api.Actor, id string) error {
		return web.Call(ctx, "pma.login", actor, "", VhostIDArgs{VhostID: id}, nil)
	}
	other := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	if err := call(other, "v00001"); err == nil {
		t.Error("another owner signed in to v00001")
	}
	for range maxPMALogins {
		login(t, web, owner)
	}
	wantCode(t, call(owner, "v00001"), api.CodeLimitExceeded)

	if err := e.store.SetVhostStatus(ctx, 1, state.VhostSuspended); err != nil {
		t.Fatal(err)
	}
	wantCode(t, call(owner, "v00001"), api.CodeConflict)
	if err := e.store.SetVhostStatus(ctx, 1, state.VhostActive); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetPMASite(ctx, false, "db.panel.example.com", "panel.example.com", "8.4"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, call(owner, "v00001"), api.CodeConflict)
	var avail PMAAvailable
	if err := web.Call(ctx, "pma.available", owner, "", struct{}{}, &avail); err != nil || avail.Enabled || avail.Hostname != "" {
		t.Errorf("available = %+v, %v", avail, err)
	}
}

func TestPMALoginFailedCreateIsForgotten(t *testing.T) {
	e, web, owner := loginEnv(t)
	e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "CREATE USER 'pma_") }).Fail("ERROR 1396 (HY000)").Times(1)
	wantCode(t, web.Call(context.Background(), "pma.login", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeApplyFailed)
	if got := pmaUsers(t, e); len(got) != 0 {
		t.Errorf("recorded = %v", got)
	}
}

func TestPMALoginExpiry(t *testing.T) {
	ctx := context.Background()
	e, web, owner := loginEnv(t)
	old := login(t, web, owner)
	e.now = e.now.Add(time.Hour)
	fresh := login(t, web, owner)
	e.now = e.now.Add(time.Hour + time.Minute)
	e.run.OnCall(func(c system.Call) bool { return strings.Contains(string(c.Stdin), "KILL USER") }).
		Fail("ERROR 1094 (HY000) at line 1: Unknown thread id")
	mark := len(e.run.Calls())
	if err := dropExpiredPMAUsers(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	sql := allSQL(e, mark)
	for _, want := range []string{"DROP USER IF EXISTS '" + old.User + "'@'localhost'", "KILL USER '" + old.User + "'@'localhost'"} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL lacks %q:\n%s", want, sql)
		}
	}
	if strings.Contains(sql, fresh.User) {
		t.Errorf("dropped the unexpired account:\n%s", sql)
	}
	if got := pmaUsers(t, e); !slices.Equal(got, []string{fresh.User}) {
		t.Errorf("recorded = %v", got)
	}
}

func TestPMADisableDropsAccounts(t *testing.T) {
	e, web, owner := loginEnv(t)
	l := login(t, web, owner)
	admin := adminSession(t, e, web)
	mark := len(e.run.Calls())
	if v := runJob(t, web, "pma.disable", admin, struct{}{}); v.Status != state.JobSucceeded {
		t.Fatalf("disable: %+v", v)
	}
	if !strings.Contains(allSQL(e, mark), "DROP USER IF EXISTS '"+l.User+"'@'localhost'") {
		t.Error("disabling kept the sign-in account")
	}
	if got := pmaUsers(t, e); len(got) != 0 {
		t.Errorf("recorded = %v", got)
	}
}

func TestDiskLimitRevokesPMAWrites(t *testing.T) {
	e, web, owner := loginEnv(t)
	l := login(t, web, owner)
	mark := len(e.run.Calls())
	u := OwnerUsage{OwnerID: owner.OwnerID, Vhosts: []VhostUsage{{VhostID: "v00001", DiskBytes: 1 << 20}}, LimitBytes: 1 << 30}
	if err := setWriteLimits(context.Background(), e.store, e.host, u, true); err != nil {
		t.Fatal(err)
	}
	if want := "REVOKE INSERT, UPDATE, CREATE ON `v00001\\_%`.* FROM '" + l.User + "'@'localhost'"; !strings.Contains(allSQL(e, mark), want) {
		t.Errorf("SQL lacks %q", want)
	}
}

func TestSuspendAndDeleteDropPMAAccounts(t *testing.T) {
	for _, c := range []struct {
		name, op string
		admin    bool
		args     any
	}{
		{"owner disable", "vhost.disable", false, VhostIDArgs{VhostID: "v00001"}},
		{"admin suspend", "vhost.suspend", true, VhostIDArgs{VhostID: "v00001"}},
		{"delete", "vhost.delete", false, VhostDeleteArgs{VhostID: "v00001", Confirm: "shop.example.com"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, web, owner := loginEnv(t)
			l := login(t, web, owner)
			actor := owner
			if c.admin {
				actor = adminSession(t, e, web)
			}
			mark := len(e.run.Calls())
			if v := runJob(t, web, c.op, actor, c.args); v.Status != state.JobSucceeded {
				t.Fatalf("%s: %+v", c.op, v)
			}
			sql := allSQL(e, mark)
			for _, want := range []string{"DROP USER IF EXISTS '" + l.User + "'@'localhost'", "KILL USER '" + l.User + "'@'localhost'"} {
				if !strings.Contains(sql, want) {
					t.Errorf("SQL lacks %q:\n%s", want, sql)
				}
			}
			if got := pmaUsers(t, e); len(got) != 0 {
				t.Errorf("recorded = %v", got)
			}
		})
	}
}
