package mariadb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/system"
)

func TestIdentAndAccount(t *testing.T) {
	if got, err := Ident("v00012_app"); err != nil || got != "`v00012_app`" {
		t.Errorf("Ident = %q, %v", got, err)
	}
	if got, err := Account("v00012_ro"); err != nil || got != "'v00012_ro'@'localhost'" {
		t.Errorf("Account = %q, %v", got, err)
	}
	for _, bad := range []string{"", "a`b", "a'b", "a b", "A", "a;drop", "a-b", "a\x00", "a%", strings.Repeat("a", 65)} {
		if _, err := Ident(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Ident(%q) = %v", bad, err)
		}
		if _, err := Account(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Account(%q) = %v", bad, err)
		}
	}
}

func TestGrantEscaping(t *testing.T) {
	if got, err := GrantDB("v00012_app"); err != nil || got != "`v00012\\_app`" {
		t.Errorf("GrantDB = %q, %v", got, err)
	}
	// 32 characters with 6 underscores escape to 38: fine. 60 with 5 escape to 65: refused.
	if _, err := GrantDB("v00012_a_b_c_d_e_abcdefghijklmn"); err != nil {
		t.Errorf("short escaped name refused: %v", err)
	}
	long := "v00012_" + strings.Repeat("a_", 26) + "z"
	if len(long) > 64 {
		t.Fatalf("test name too long: %d", len(long))
	}
	if _, err := GrantDB(long); !errors.Is(err, ErrInvalidName) {
		t.Errorf("GrantDB(%d chars, escaped over 64) = %v", len(long), err)
	}
	if got, err := GrantVhostDatabases("v00012"); err != nil || got != "`v00012\\_%`" {
		t.Errorf("GrantVhostDatabases = %q, %v", got, err)
	}
	if _, err := GrantVhostDatabases("v00012_x"); err == nil {
		t.Error("GrantVhostDatabases accepted an underscore")
	}
}

func TestString(t *testing.T) {
	for in, want := range map[string]string{
		"abc":       "'abc'",
		"it's":      `'it\'s'`,
		`a\b`:       `'a\\b'`,
		"a\x00b\nc": `'a\0b\nc'`,
		"\r\x1a":    `'\r\Z'`,
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestNewPassword(t *testing.T) {
	a, err := NewPassword()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewPassword()
	if len(a) != passwordLength || a == b || strings.Trim(a, passwordAlphabet) != "" {
		t.Errorf("passwords %q and %q", a, b)
	}
}

func TestStatements(t *testing.T) {
	sql, err := CreatePrimaryUser("v00012", "pw'x", 20)
	if err != nil || sql != "CREATE USER 'v00012'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('pw\\'x') WITH MAX_USER_CONNECTIONS 20;\n" {
		t.Errorf("CreatePrimaryUser = %q, %v", sql, err)
	}
	sql, err = CreateDatabase("v00012_app", "v00012")
	if err != nil || !strings.Contains(sql, "CREATE DATABASE `v00012_app` CHARACTER SET utf8mb4") ||
		!strings.Contains(sql, "GRANT ALL PRIVILEGES ON `v00012\\_app`.* TO 'v00012'@'localhost'") {
		t.Errorf("CreateDatabase = %q, %v", sql, err)
	}
	sql, err = CreateUser("v00012_ro", "v00012", "secret", PrivilegesRead, 5)
	if err != nil || !strings.Contains(sql, "GRANT SELECT, SHOW VIEW ON `v00012\\_%`.* TO 'v00012_ro'@'localhost'") ||
		!strings.Contains(sql, "WITH MAX_USER_CONNECTIONS 5") {
		t.Errorf("CreateUser = %q, %v", sql, err)
	}
	if _, err := CreateUser("v00012_ro", "v00012", "x", "root", 5); err == nil {
		t.Error("unknown privilege level accepted")
	}
	revoke, err := RevokeWrites("v00012", []string{"v00012_app"}, []string{"v00012_rw"})
	want := []string{
		"REVOKE INSERT, UPDATE, CREATE ON `v00012\\_app`.* FROM 'v00012'@'localhost'",
		"REVOKE INSERT, UPDATE, CREATE ON `v00012\\_%`.* FROM 'v00012_rw'@'localhost'",
	}
	if err != nil || strings.Join(revoke, "|") != strings.Join(want, "|") {
		t.Errorf("RevokeWrites = %q, %v", revoke, err)
	}
	restore, _ := RestoreWrites("v00012", []string{"v00012_app"}, nil)
	if len(restore) != 1 || !strings.HasPrefix(restore[0], "GRANT INSERT, UPDATE, CREATE ON `v00012\\_app`.* TO") {
		t.Errorf("RestoreWrites = %q", restore)
	}
	sql, err = DatabaseSizes("v00012")
	if err != nil || !strings.Contains(sql, `LIKE 'v00012\\_%'`) {
		t.Errorf("DatabaseSizes = %q, %v", sql, err)
	}
	sql, err = DatabaseInfo("v00012")
	if err != nil || !strings.Contains(sql, `t.table_collation LIKE 'utf8\_%' OR t.table_collation LIKE 'utf8mb3\_%'`) {
		t.Errorf("DatabaseInfo = %q, %v", sql, err)
	}
	sql, err = SetMaxConnections("v00012_ro", 30)
	if err != nil || sql != "ALTER USER 'v00012_ro'@'localhost' WITH MAX_USER_CONNECTIONS 30;\n" {
		t.Errorf("SetMaxConnections = %q, %v", sql, err)
	}
	if _, err := SetMaxConnections("v00012_ro", -1); err == nil {
		t.Error("SetMaxConnections accepted a negative limit")
	}
	sql, err = Connections("v00012")
	if err != nil || !strings.Contains(sql, `u.user = 'v00012' OR u.user LIKE 'v00012\\_%'`) {
		t.Errorf("Connections = %q, %v", sql, err)
	}
	if _, err := Connections("v00012' OR 1=1 -- "); err == nil {
		t.Error("Connections accepted a name that is not a vhost ID")
	}
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	f := &system.Fake{}
	f.On(clientBinary).Return(system.Result{Stdout: []byte("v00012_app\t1024\nv00012_shop\t0\n")}, nil).Times(1)
	c := Client{Run: f}
	rows, err := c.Query(ctx, "SELECT 1;")
	if err != nil || len(rows) != 2 || rows[0][0] != "v00012_app" || rows[0][1] != "1024" {
		t.Errorf("Query = %q, %v", rows, err)
	}
	if call := f.Calls()[0]; strings.Join(call.Argv, " ") != "/usr/bin/mariadb --protocol=socket --batch --skip-column-names" || string(call.Stdin) != "SELECT 1;" {
		t.Errorf("call = %+v", call)
	}

	f.On(clientBinary).Fail("ERROR 1141 (42000) at line 1: There is no such grant defined").Times(1)
	if err := c.ExecEach(ctx, []string{"REVOKE a", "REVOKE b"}, NoSuchGrant); err != nil {
		t.Errorf("missing grant not allowed: %v", err)
	}
	f.On(clientBinary).Fail("ERROR 1045 (28000): Access denied").Times(1)
	if err := c.ExecEach(ctx, []string{"REVOKE a"}, NoSuchGrant); err == nil {
		t.Error("access denied treated as done")
	}
}

func TestVersion(t *testing.T) {
	ctx := context.Background()
	f := &system.Fake{}
	f.On(clientBinary).Return(system.Result{Stdout: []byte("10.11.10-MariaDB-log\n")}, nil).Times(1)
	c := Client{Run: f}
	if v, err := c.Version(ctx); err != nil || v != "10.11.10" {
		t.Errorf("Version = %q, %v", v, err)
	}
	if got := f.Calls()[0].Stdin; string(got) != "SELECT VERSION();\n" {
		t.Errorf("stdin = %q", got)
	}
	f.On(clientBinary).Return(system.Result{Stdout: []byte("not a version\n")}, nil).Times(1)
	if _, err := c.Version(ctx); err == nil {
		t.Error("an unexpected reply passed as a version")
	}
}

func TestUpgradeNeeded(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		err     error
		want    bool
		wantErr bool
	}{
		{nil, true, false},
		{&system.ExitError{Program: upgradeBinary, ExitCode: 1}, false, false},
		{&system.ExitError{Program: upgradeBinary, ExitCode: 2}, false, true},
	} {
		f := &system.Fake{}
		f.On(upgradeBinary, "--check-if-upgrade-is-needed").Return(system.Result{}, tc.err)
		got, err := (Client{Run: f}).UpgradeNeeded(ctx)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("with %v: UpgradeNeeded = %v, %v", tc.err, got, err)
		}
	}
}

func TestSetHash(t *testing.T) {
	const hash = "*0123456789ABCDEF0123456789ABCDEF01234567"
	got, err := SetPrimaryHash("v00012", hash)
	if err != nil || got != "ALTER USER 'v00012'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING '"+hash+"';\n" {
		t.Errorf("SetPrimaryHash = %q, %v", got, err)
	}
	got, err = SetHash("v00012_ro", hash)
	if err != nil || got != "ALTER USER 'v00012_ro'@'localhost' IDENTIFIED BY PASSWORD '"+hash+"';\n" {
		t.Errorf("SetHash = %q, %v", got, err)
	}
	for _, bad := range []string{"", "*0123", "0123456789ABCDEF0123456789ABCDEF012345678", "*0123456789abcdef0123456789abcdef01234567", hash + "'; DROP USER x; --"} {
		if _, err := SetPrimaryHash("v00012", bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("SetPrimaryHash(%q) = %v", bad, err)
		}
		if _, err := SetHash("v00012_ro", bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("SetHash(%q) = %v", bad, err)
		}
	}
	if _, err := SetHash("a'b", hash); !errors.Is(err, ErrInvalidName) {
		t.Errorf("SetHash of a bad name = %v", err)
	}
}

func TestServerQueries(t *testing.T) {
	sv := ServerValues()
	for _, want := range []string{"SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime', ", "SHOW GLOBAL VARIABLES WHERE Variable_name IN (",
		"'innodb_buffer_pool_size'", "'bind_address'"} {
		if !strings.Contains(sv, want) {
			t.Errorf("ServerValues lacks %q:\n%s", want, sv)
		}
	}
	if strings.Count(sv, ";\n") != 2 {
		t.Errorf("ServerValues is not two statements:\n%s", sv)
	}
	if got := VhostConnections(); strings.Contains(got, "info,") || strings.Contains(got, ", info") || !strings.Contains(got, "MAX(time)") {
		t.Errorf("VhostConnections reads query text or no time:\n%s", got)
	}
	if got := VhostDatabaseUsage(); !strings.Contains(got, "LEFT JOIN information_schema.tables") {
		t.Errorf("VhostDatabaseUsage skips empty databases:\n%s", got)
	}
}
