package mariadb

import (
	"fmt"
	"regexp"
	"strings"
)

// Privileges are the grant levels of an extra DB user.
type Privileges string

// Grant levels.
const (
	PrivilegesAll  Privileges = "all"
	PrivilegesRead Privileges = "read"
)

func (p Privileges) sql() (string, error) {
	switch p {
	case PrivilegesAll:
		return "ALL PRIVILEGES", nil
	case PrivilegesRead:
		return "SELECT, SHOW VIEW", nil
	}
	return "", fmt.Errorf("%w: privileges %q", ErrInvalidName, p)
}

// writePrivileges are revoked when an owner reaches their disk limit (§9).
const writePrivileges = "INSERT, UPDATE, CREATE"

func stmts(lines ...string) string { return strings.Join(lines, ";\n") + ";\n" }

// CreatePrimaryUser creates a vhost's primary user: unix_socket for the vhost's processes, or
// a password for tunneled clients (§9).
func CreatePrimaryUser(vhostID, password string, maxConnections int) (string, error) {
	acct, err := Account(vhostID)
	if err != nil {
		return "", err
	}
	return stmts(fmt.Sprintf("CREATE USER %s IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD(%s) WITH MAX_USER_CONNECTIONS %d",
		acct, String(password), maxConnections)), nil
}

// SetPrimaryPassword replaces the primary user's password and keeps unix_socket.
func SetPrimaryPassword(vhostID, password string) (string, error) {
	acct, err := Account(vhostID)
	if err != nil {
		return "", err
	}
	return stmts(fmt.Sprintf("ALTER USER %s IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD(%s)",
		acct, String(password))), nil
}

// CreateDatabase creates a database in utf8mb4 and grants it to the vhost's primary user.
func CreateDatabase(name, primary string) (string, error) {
	db, err := Ident(name)
	if err != nil {
		return "", err
	}
	grantDB, err := GrantDB(name)
	if err != nil {
		return "", err
	}
	acct, err := Account(primary)
	if err != nil {
		return "", err
	}
	return stmts(
		fmt.Sprintf("CREATE DATABASE %s CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", db),
		fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s", grantDB, acct),
	), nil
}

// DropDatabase drops a database, ignoring one already gone.
func DropDatabase(name string) (string, error) {
	db, err := Ident(name)
	if err != nil {
		return "", err
	}
	return stmts("DROP DATABASE IF EXISTS " + db), nil
}

// RecreateDatabase empties a database by dropping and creating it again. Its grants outlive
// the drop, so the vhost keeps exactly the rights it had, including any quota revoke.
func RecreateDatabase(name string) (string, error) {
	db, err := Ident(name)
	if err != nil {
		return "", err
	}
	return stmts(
		"DROP DATABASE IF EXISTS "+db,
		fmt.Sprintf("CREATE DATABASE %s CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", db),
	), nil
}

// RevokeDatabase takes the primary user's grant on a database, which outlives a dropped
// database otherwise. Run it with ExecEach, allowing NoSuchGrant.
func RevokeDatabase(name, primary string) ([]string, error) {
	grantDB, err := GrantDB(name)
	if err != nil {
		return nil, err
	}
	acct, err := Account(primary)
	if err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("REVOKE ALL PRIVILEGES ON %s.* FROM %s", grantDB, acct)}, nil
}

// CreateUser creates an extra DB user with privileges on all of a vhost's databases.
func CreateUser(name, vhostID, password string, p Privileges, maxConnections int) (string, error) {
	acct, err := Account(name)
	if err != nil {
		return "", err
	}
	pattern, err := GrantVhostDatabases(vhostID)
	if err != nil {
		return "", err
	}
	privs, err := p.sql()
	if err != nil {
		return "", err
	}
	return stmts(
		fmt.Sprintf("CREATE USER %s IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS %d", acct, String(password), maxConnections),
		fmt.Sprintf("GRANT %s ON %s.* TO %s", privs, pattern, acct),
	), nil
}

// SetMaxConnections changes how many connections a DB user may hold at once.
func SetMaxConnections(name string, n int) (string, error) {
	acct, err := Account(name)
	if err != nil {
		return "", err
	}
	if n < 0 {
		return "", fmt.Errorf("%w: connection limit %d", ErrInvalidName, n)
	}
	return stmts(fmt.Sprintf("ALTER USER %s WITH MAX_USER_CONNECTIONS %d", acct, n)), nil
}

// SetPassword replaces an extra user's password.
func SetPassword(name, password string) (string, error) {
	acct, err := Account(name)
	if err != nil {
		return "", err
	}
	return stmts(fmt.Sprintf("ALTER USER %s IDENTIFIED BY %s", acct, String(password))), nil
}

// DropUsers drops accounts, ignoring ones already gone.
func DropUsers(names ...string) (string, error) {
	lines := make([]string, 0, len(names))
	for _, n := range names {
		acct, err := Account(n)
		if err != nil {
			return "", err
		}
		lines = append(lines, "DROP USER IF EXISTS "+acct)
	}
	return stmts(lines...), nil
}

// KillUser ends every connection of an account. Run it with ExecEach, allowing NoSuchThread,
// so an account without connections is no error.
func KillUser(name string) (string, error) {
	acct, err := Account(name)
	if err != nil {
		return "", err
	}
	return "KILL USER " + acct, nil
}

// DropDatabases drops databases, ignoring ones already gone.
func DropDatabases(names ...string) (string, error) {
	lines := make([]string, 0, len(names))
	for _, n := range names {
		db, err := Ident(n)
		if err != nil {
			return "", err
		}
		lines = append(lines, "DROP DATABASE IF EXISTS "+db)
	}
	return stmts(lines...), nil
}

// DatabaseSizes returns the query for the bytes used by each database of a vhost; rows are
// name and size.
func DatabaseSizes(vhostID string) (string, error) {
	if !namePattern.MatchString(vhostID) || strings.Contains(vhostID, "_") {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, vhostID)
	}
	return stmts("SELECT table_schema, COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables" +
		" WHERE table_schema LIKE " + String(vhostID+`\_%`) + " GROUP BY table_schema"), nil
}

// DatabaseInfo returns the query describing each database of a vhost; rows are name, default
// collation, number of tables and views, bytes in data and indexes, number of MyISAM tables,
// and number of tables in three-byte UTF-8, which MariaDB names utf8 or utf8mb3.
func DatabaseInfo(vhostID string) (string, error) {
	if !namePattern.MatchString(vhostID) || strings.Contains(vhostID, "_") {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, vhostID)
	}
	return stmts("SELECT s.schema_name, s.default_collation_name, COUNT(t.table_name), COALESCE(SUM(t.data_length + t.index_length), 0)," +
		" COUNT(CASE WHEN t.engine = 'MyISAM' THEN 1 END)," +
		" COUNT(CASE WHEN t.table_collation LIKE 'utf8\\_%' OR t.table_collation LIKE 'utf8mb3\\_%' THEN 1 END)" +
		" FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name" +
		" WHERE s.schema_name LIKE " + String(vhostID+`\_%`) + " GROUP BY s.schema_name, s.default_collation_name"), nil
}

// Connections returns the query listing a vhost's DB users; rows are name, the connection
// limit MariaDB enforces (0 for none of its own), and connections open now.
func Connections(vhostID string) (string, error) {
	if !namePattern.MatchString(vhostID) || strings.Contains(vhostID, "_") {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, vhostID)
	}
	return stmts("SELECT u.user, u.max_user_connections, COUNT(p.id)" +
		" FROM mysql.user u LEFT JOIN information_schema.processlist p ON p.user = u.user" +
		" WHERE u.host = 'localhost' AND (u.user = " + String(vhostID) + " OR u.user LIKE " + String(vhostID+`\_%`) + ")" +
		" GROUP BY u.user, u.max_user_connections"), nil
}

// RevokeWrites takes INSERT, UPDATE, and CREATE on a vhost's databases from its primary user
// and from writeUsers, its extra users with full privileges, while the owner is over their disk
// limit; SELECT and DELETE stay so they can clean up (§9). Run the statements with ExecEach,
// allowing NoSuchGrant and NoSuchTableGrant, so a repeat is harmless.
func RevokeWrites(vhostID string, databases, writeUsers []string) ([]string, error) {
	return writeGrants("REVOKE", "FROM", vhostID, databases, writeUsers)
}

// RestoreWrites gives back what RevokeWrites took.
func RestoreWrites(vhostID string, databases, writeUsers []string) ([]string, error) {
	return writeGrants("GRANT", "TO", vhostID, databases, writeUsers)
}

func writeGrants(verb, prep, vhostID string, databases, writeUsers []string) ([]string, error) {
	primary, err := Account(vhostID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, db := range databases {
		grantDB, err := GrantDB(db)
		if err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s %s ON %s.* %s %s", verb, writePrivileges, grantDB, prep, primary))
	}
	if len(writeUsers) > 0 {
		pattern, err := GrantVhostDatabases(vhostID)
		if err != nil {
			return nil, err
		}
		for _, u := range writeUsers {
			acct, err := Account(u)
			if err != nil {
				return nil, err
			}
			out = append(out, fmt.Sprintf("%s %s ON %s.* %s %s", verb, writePrivileges, pattern, prep, acct))
		}
	}
	return out, nil
}

// AllDatabaseSizes returns the query for the bytes used by every vhost database; rows are name
// and size.
func AllDatabaseSizes() string {
	return stmts("SELECT table_schema, COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables" +
		" WHERE table_schema REGEXP '^v[0-9]{5}_' GROUP BY table_schema")
}

// nativeHash is mysql_native_password's stored form, as mysql.global_priv holds it.
var nativeHash = regexp.MustCompile(`^\*[0-9A-F]{40}$`)

// SetPrimaryHash gives a vhost's primary user a stored password hash, as a server backup holds
// it, and keeps unix_socket.
func SetPrimaryHash(vhostID, hash string) (string, error) {
	acct, err := Account(vhostID)
	if err != nil {
		return "", err
	}
	if !nativeHash.MatchString(hash) {
		return "", fmt.Errorf("%w: password hash of %s", ErrInvalidName, vhostID)
	}
	return stmts(fmt.Sprintf("ALTER USER %s IDENTIFIED VIA unix_socket OR mysql_native_password USING %s", acct, String(hash))), nil
}

// SetHash gives an extra user a stored password hash.
func SetHash(name, hash string) (string, error) {
	acct, err := Account(name)
	if err != nil {
		return "", err
	}
	if !nativeHash.MatchString(hash) {
		return "", fmt.Errorf("%w: password hash of %s", ErrInvalidName, name)
	}
	return stmts(fmt.Sprintf("ALTER USER %s IDENTIFIED BY PASSWORD %s", acct, String(hash))), nil
}

// serverValues are the status counters and variables ServerValues reads.
var serverValues = []string{"Uptime", "Threads_connected", "Max_used_connections", "Threads_running", "Questions",
	"Slow_queries", "Aborted_connects", "Innodb_buffer_pool_reads", "Innodb_buffer_pool_read_requests",
	"max_connections", "innodb_buffer_pool_size", "bind_address", "event_scheduler", "datadir"}

// ServerValues returns the query for the server's health counters and the variables the
// database page shows; rows are name and value, status counters capitalized as MariaDB names
// them.
func ServerValues() string {
	quoted := make([]string, len(serverValues))
	for i, v := range serverValues {
		quoted[i] = String(v)
	}
	in := " WHERE Variable_name IN (" + strings.Join(quoted, ", ") + ")"
	return stmts("SHOW GLOBAL STATUS"+in, "SHOW GLOBAL VARIABLES"+in)
}

// VhostDatabaseUsage returns the query for every vhost database, empty ones included; rows are
// name and bytes in data and indexes.
func VhostDatabaseUsage() string {
	return stmts("SELECT s.schema_name, COALESCE(SUM(t.data_length + t.index_length), 0)" +
		" FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name" +
		" WHERE s.schema_name REGEXP '^v[0-9]{5}_' GROUP BY s.schema_name")
}

// VhostConnections returns the query for the open connections of every vhost DB user; rows are
// user, connections and the longest one's seconds in its current state. It reads no query text.
func VhostConnections() string {
	return stmts("SELECT user, COUNT(*), MAX(time) FROM information_schema.processlist" +
		" WHERE user REGEXP '^v[0-9]{5}(_|$)' GROUP BY user")
}
