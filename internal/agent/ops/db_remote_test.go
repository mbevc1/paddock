package ops

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const remoteHash = "*0123456789ABCDEF0123456789ABCDEF01234567"

var remoteStmt = regexp.MustCompile(`^(CREATE USER|DROP USER IF EXISTS) '([a-z0-9_]+)'@'([0-9./]+)'`)

// fakeRemoteAccounts makes MariaDB remember the remote accounts the agent creates and drops,
// and gives every extra user the same local password hash.
func fakeRemoteAccounts(e *env) map[string]bool {
	accounts := map[string]bool{}
	var list *system.Rule
	e.run.OnCall(func(c system.Call) bool {
		if c.Argv[0] == "/usr/bin/mariadb" {
			if m := remoteStmt.FindStringSubmatch(string(c.Stdin)); m != nil {
				accounts[m[2]+"@"+m[3]] = m[1] == "CREATE USER"
				if m[1] != "CREATE USER" {
					delete(accounts, m[2]+"@"+m[3])
				}
			}
			var rows strings.Builder
			for _, k := range slices.Sorted(func(yield func(string) bool) {
				for k := range accounts {
					if !yield(k) {
						return
					}
				}
			}) {
				u, h, _ := strings.Cut(k, "@")
				rows.WriteString(u + "\t" + h + "\n")
			}
			list.Return(system.Result{Stdout: []byte(rows.String())}, nil)
		}
		return false
	})
	list = e.run.OnCall(stdinHas(mariadb.RemoteAccounts()))
	e.run.OnCall(stdinHas(mariadb.ExtraUserHashes())).Return(system.Result{Stdout: []byte("v00001_app\t" + remoteHash + "\n")}, nil)
	return accounts
}

func remoteSQL(e *env, mark int) []string {
	var out []string
	for _, s := range sqlSent(e, mark) {
		if strings.Contains(s, "'@'10.") {
			out = append(out, s)
		}
	}
	return out
}

func TestDBUserRemoteAccess(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	accounts := fakeRemoteAccounts(e)
	fakeFirewall(e)
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	root := e.client(0)
	if err := e.store.SetDBListen(ctx, []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "10.9.0.0/16"}}}); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "dbuser.create", owner, "", DBUserCreateArgs{VhostID: "v00001", Suffix: "app", Grants: mariadb.PrivilegesAll}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts := func(want ...string) {
		t.Helper()
		var got []string
		for k := range accounts {
			got = append(got, k)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("remote accounts = %q, want %q", got, want)
		}
	}
	const a24, a16 = "v00001_app@10.8.0.0/255.255.255.0", "v00001_app@10.9.0.0/255.255.0.0"
	wantAccounts()

	on := DBUserRemoteArgs{VhostID: "v00001", Suffix: "app", Remote: true}
	wantCode(t, web.Call(ctx, "dbuser.remote.set", owner, "", on, nil), api.CodeForbidden)
	mark := len(e.run.Calls())
	if err := root.Call(ctx, "dbuser.remote.set", nil, "", on, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts(a24, a16)
	const acct = "'v00001_app'@'10.8.0.0/255.255.255.0'"
	if got := remoteSQL(e, mark); !slices.Contains(got, "CREATE USER "+acct+" IDENTIFIED BY PASSWORD '"+remoteHash+"' WITH MAX_USER_CONNECTIONS 20;") ||
		!slices.Contains(got, "GRANT ALL PRIVILEGES ON `v00001\\_%`.* TO "+acct+";") {
		t.Errorf("turning remote access on sent %q", got)
	}
	if u, _ := e.store.GetDBUser(ctx, "v00001_app"); !u.Remote {
		t.Error("state does not record remote access")
	}

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "dbuser.password.reset", owner, "", DBArgs{VhostID: "v00001", Suffix: "app"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := remoteSQL(e, mark); !slices.Contains(got, "ALTER USER "+acct+" IDENTIFIED BY PASSWORD '"+remoteHash+"' WITH MAX_USER_CONNECTIONS 20;") {
		t.Errorf("a password reset sent %q to the remote accounts", got)
	}

	if err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts(a24)
	if err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}, Disabled: true}}}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts()
	if err := root.Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "10.9.0.0/16"}}}}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts(a24, a16)

	if err := root.Call(ctx, "dbuser.remote.set", nil, "", DBUserRemoteArgs{VhostID: "v00001", Suffix: "app"}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts()
	if err := root.Call(ctx, "dbuser.remote.set", nil, "", on, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts(a24, a16)
	if err := web.Call(ctx, "dbuser.delete", owner, "", DBArgs{VhostID: "v00001", Suffix: "app"}, nil); err != nil {
		t.Fatal(err)
	}
	wantAccounts()

	wantCode(t, root.Call(ctx, "dbuser.remote.set", nil, "", on, nil), api.CodeNotFound)
	wantCode(t, root.Call(ctx, "dbuser.remote.set", nil, "", DBUserRemoteArgs{VhostID: "v00001", Suffix: "x'y", Remote: true}, nil), api.CodeInvalidArgument)
}

func TestDBListenAllowsRemoteAccounts(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	fakeFirewall(e)
	e.run.OnCall(stdinHas("SELECT VERSION()")).Return(system.Result{Stdout: []byte("10.11.10-MariaDB\n")}, nil)
	e.run.OnCall(stdinHas("mysql.global_priv WHERE Host NOT IN")).Return(system.Result{Stdout: []byte("v00001_app\t10.8.0.0/255.255.255.0\n")}, nil)
	if err := e.client(0).Await(ctx, "db.listen.set", nil, "", DBListenArgs{Addresses: []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}}, nil); err != nil {
		t.Errorf("a remote access account blocked the first listen address: %v", err)
	}
}

func TestQuotaRevokesRemoteWrites(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	fakeRemoteAccounts(e)
	if err := e.store.SetDBListen(ctx, []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "dbuser.create", owner, "", DBUserCreateArgs{VhostID: "v00001", Suffix: "app", Grants: mariadb.PrivilegesAll}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "dbuser.remote.set", nil, "", DBUserRemoteArgs{VhostID: "v00001", Suffix: "app", Remote: true}, nil); err != nil {
		t.Fatal(err)
	}
	o, _ := e.store.GetVhost(ctx, 1)
	if err := e.store.SetQuotaState(ctx, o.OwnerID, state.QuotaState{Enforced: true}); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	h := e.host
	h.mu.Lock()
	err := syncRemoteIfAny(ctx, e.store, h)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := remoteSQL(e, mark); !slices.Contains(got, "REVOKE INSERT, UPDATE, CREATE ON `v00001\\_%`.* FROM 'v00001_app'@'10.8.0.0/255.255.255.0';") {
		t.Errorf("an owner over the disk limit kept remote writes: %q", got)
	}
}

func TestVhostDeleteDropsRemoteAccounts(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	accounts := fakeRemoteAccounts(e)
	if err := e.store.SetDBListen(ctx, []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}}}); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "dbuser.create", owner, "", DBUserCreateArgs{VhostID: "v00001", Suffix: "app", Grants: mariadb.PrivilegesRead}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "dbuser.remote.set", nil, "", DBUserRemoteArgs{VhostID: "v00001", Suffix: "app", Remote: true}, nil); err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 {
		t.Fatalf("remote accounts before the delete = %v", accounts)
	}
	if v := runJob(t, web, "vhost.delete", owner, VhostDeleteArgs{VhostID: "v00001", Confirm: "shop.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("vhost.delete = %+v", v)
	}
	if len(accounts) != 0 {
		t.Errorf("remote accounts after deleting the vhost = %v", accounts)
	}
}
