package mariadb

import (
	"errors"
	"strings"
	"testing"
)

func TestRemoteUser(t *testing.T) {
	const hash = "*0123456789ABCDEF0123456789ABCDEF01234567"
	u := RemoteUser{Name: "v00012_app", Host: "10.8.0.0/255.255.255.0", VhostID: "v00012", Hash: hash, Privileges: PrivilegesAll, MaxConnections: 10}
	const acct = "'v00012_app'@'10.8.0.0/255.255.255.0'"
	got, err := CreateRemoteUser(u)
	want := []string{
		"CREATE USER " + acct + " IDENTIFIED BY PASSWORD '" + hash + "' WITH MAX_USER_CONNECTIONS 10",
		"GRANT ALL PRIVILEGES ON `v00012\\_%`.* TO " + acct,
	}
	if err != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("CreateRemoteUser = %q, %v", got, err)
	}
	u.WritesRevoked = true
	if got, _ := CreateRemoteUser(u); len(got) != 3 || got[2] != "REVOKE INSERT, UPDATE, CREATE ON `v00012\\_%`.* FROM "+acct {
		t.Errorf("CreateRemoteUser with writes revoked = %q", got)
	}
	if got, _ := UpdateRemoteUser(u); len(got) != 2 || got[0] != "ALTER USER "+acct+" IDENTIFIED BY PASSWORD '"+hash+"' WITH MAX_USER_CONNECTIONS 10" ||
		got[1] != "REVOKE INSERT, UPDATE, CREATE ON `v00012\\_%`.* FROM "+acct {
		t.Errorf("UpdateRemoteUser with writes revoked = %q", got)
	}
	u.WritesRevoked = false
	if got, _ := UpdateRemoteUser(u); len(got) != 2 || got[1] != "GRANT INSERT, UPDATE, CREATE ON `v00012\\_%`.* TO "+acct {
		t.Errorf("UpdateRemoteUser = %q", got)
	}
	u.Privileges = PrivilegesRead
	if got, _ := CreateRemoteUser(u); len(got) != 2 || got[1] != "GRANT SELECT, SHOW VIEW ON `v00012\\_%`.* TO "+acct {
		t.Errorf("a read-only remote user = %q", got)
	}
	if got, _ := UpdateRemoteUser(u); len(got) != 1 {
		t.Errorf("updating a read-only remote user = %q", got)
	}
	if got, err := DropRemoteUser("v00012_app", "10.8.0.0/255.255.255.0"); err != nil || got != "DROP USER IF EXISTS "+acct {
		t.Errorf("DropRemoteUser = %q, %v", got, err)
	}

	bad := []RemoteUser{
		{Name: "v00012", Host: u.Host},
		{Name: "v00012_app", Host: "%"},
		{Name: "v00012_app", Host: "localhost"},
		{Name: "v00012_app", Host: "10.8.0.0/24"},
		{Name: "v00012_app", Host: "10.8.0.0/255.255.255.0' OR '1"},
		{Name: "v00012_app", Host: u.Host, VhostID: "v00012", Hash: "*0123"},
		{Name: "v00012_app", Host: u.Host, VhostID: "v00012", Hash: hash, Privileges: "drop"},
	}
	for _, b := range bad {
		if _, err := CreateRemoteUser(b); !errors.Is(err, ErrInvalidName) {
			t.Errorf("CreateRemoteUser(%+v) = %v", b, err)
		}
	}
	if !IsRemoteAccount("v00012_app", "10.8.0.0/255.255.255.0") || IsRemoteAccount("root", "10.8.0.0/255.255.255.0") || IsRemoteAccount("v00012_app", "%") {
		t.Error("IsRemoteAccount")
	}
}
