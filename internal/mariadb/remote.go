package mariadb

import (
	"fmt"
	"regexp"
)

var (
	// netmaskHost is MariaDB's IPv4 network host form, 10.8.0.0/255.255.255.0.
	netmaskHost = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]{1,3}\.){3}[0-9]{1,3}$`)
	extraUser   = regexp.MustCompile(`^v[0-9]{5}_[a-z0-9]{1,8}$`)
)

// RemoteAccount quotes an extra user's account for one network, such as
// 'v00012_app'@'10.8.0.0/255.255.255.0'.
func RemoteAccount(name, host string) (string, error) {
	if !extraUser.MatchString(name) || !netmaskHost.MatchString(host) {
		return "", fmt.Errorf("%w: remote account %q@%q", ErrInvalidName, name, host)
	}
	return "'" + name + "'@'" + host + "'", nil
}

// IsRemoteAccount reports whether an account has the shape of one Paddock makes for remote
// access: an extra user with a network host.
func IsRemoteAccount(user, host string) bool {
	return extraUser.MatchString(user) && netmaskHost.MatchString(host)
}

// RemoteAccounts returns the query for the accounts shaped like remote access ones; rows are
// user and host.
func RemoteAccounts() string {
	return "SELECT User, Host FROM mysql.global_priv WHERE Host LIKE '%/%' AND User REGEXP '^v[0-9]{5}_[a-z0-9]{1,8}$';\n"
}

// ExtraUserHashes returns the query for the stored password hash of every extra user's local
// account; rows are user and hash.
func ExtraUserHashes() string {
	return "SELECT User, JSON_VALUE(Priv, '$.authentication_string') FROM mysql.global_priv WHERE Host = 'localhost' AND User REGEXP '^v[0-9]{5}_[a-z0-9]{1,8}$';\n"
}

// RemoteUser describes an extra user's account for one network: the local account's password
// hash, its privileges on the vhost's databases, its connection limit, and whether the owner's
// disk limit has taken its writes.
type RemoteUser struct {
	Name, Host, VhostID, Hash string
	Privileges                Privileges
	MaxConnections            int
	WritesRevoked             bool
}

// CreateRemoteUser returns the statements that create the account and grant it what the local
// account has. Run them with ExecEach.
func CreateRemoteUser(u RemoteUser) ([]string, error) {
	acct, pattern, privs, err := u.parts()
	if err != nil {
		return nil, err
	}
	out := []string{
		fmt.Sprintf("CREATE USER %s IDENTIFIED BY PASSWORD %s WITH MAX_USER_CONNECTIONS %d", acct, String(u.Hash), u.MaxConnections),
		fmt.Sprintf("GRANT %s ON %s.* TO %s", privs, pattern, acct),
	}
	if u.Privileges == PrivilegesAll && u.WritesRevoked {
		out = append(out, fmt.Sprintf("REVOKE %s ON %s.* FROM %s", writePrivileges, pattern, acct))
	}
	return out, nil
}

// UpdateRemoteUser returns the statements that bring an existing account's password,
// connection limit and writes in line with the local account. Run them with ExecEach, allowing
// NoSuchGrant.
func UpdateRemoteUser(u RemoteUser) ([]string, error) {
	acct, pattern, _, err := u.parts()
	if err != nil {
		return nil, err
	}
	out := []string{fmt.Sprintf("ALTER USER %s IDENTIFIED BY PASSWORD %s WITH MAX_USER_CONNECTIONS %d", acct, String(u.Hash), u.MaxConnections)}
	if u.Privileges == PrivilegesAll {
		if u.WritesRevoked {
			out = append(out, fmt.Sprintf("REVOKE %s ON %s.* FROM %s", writePrivileges, pattern, acct))
		} else {
			out = append(out, fmt.Sprintf("GRANT %s ON %s.* TO %s", writePrivileges, pattern, acct))
		}
	}
	return out, nil
}

// DropRemoteUser returns the statement that drops the account, ignoring one already gone.
func DropRemoteUser(name, host string) (string, error) {
	acct, err := RemoteAccount(name, host)
	if err != nil {
		return "", err
	}
	return "DROP USER IF EXISTS " + acct, nil
}

func (u RemoteUser) parts() (acct, pattern, privs string, err error) {
	if acct, err = RemoteAccount(u.Name, u.Host); err != nil {
		return
	}
	if pattern, err = GrantVhostDatabases(u.VhostID); err != nil {
		return
	}
	if !nativeHash.MatchString(u.Hash) {
		err = fmt.Errorf("%w: password hash of %s", ErrInvalidName, u.Name)
		return
	}
	if u.MaxConnections < 0 {
		err = fmt.Errorf("%w: connection limit %d", ErrInvalidName, u.MaxConnections)
		return
	}
	privs, err = u.Privileges.sql()
	return
}
