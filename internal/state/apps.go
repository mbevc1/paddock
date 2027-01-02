package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// App is what an app vhost (§22) runs: a program in its private folder, behind the front.
type App struct {
	// Program is the program's path relative to the private folder, where it also runs.
	Program string
	Args    []string
	// Env holds the program's environment settings, which may be secrets.
	Env map[string]string
	// Port is the TCP port the program listens on, unique on the server.
	Port int
	// Networks are the addresses and networks that may visit the app; empty lets everyone in.
	Networks []string
	// Started says the program has been started once, and so starts at boot.
	Started bool
}

// CreateAppVhost records an app vhost as CreateVhost records a site. A port another app has is
// ErrPortTaken.
func (s *Store) CreateAppVhost(ctx context.Context, ownerID int64, a App, primary string, aliases []string) (Vhost, error) {
	return s.insertVhost(ctx, 0, ownerID, "", nil, &a, primary, aliases)
}

// ErrPortTaken reports a port that belongs to another app vhost.
var ErrPortTaken = fmt.Errorf("%w: port taken by another app", ErrConflict)

func appJSON(a App) (args, env, networks string, err error) {
	if a.Args == nil {
		a.Args = []string{}
	}
	if a.Env == nil {
		a.Env = map[string]string{}
	}
	if a.Networks == nil {
		a.Networks = []string{}
	}
	out := make([]string, 3)
	for i, v := range []any{a.Args, a.Env, a.Networks} {
		b, err := json.Marshal(v)
		if err != nil {
			return "", "", "", err
		}
		out[i] = string(b)
	}
	return out[0], out[1], out[2], nil
}

func insertApp(ctx context.Context, tx *sql.Tx, n int, a App) error {
	args, env, networks, err := appJSON(a)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO vhost_apps (vhost_n, program, port, args, env, networks, started)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, n, a.Program, a.Port, args, env, networks, a.Started)
	if isConstraint(err) {
		return ErrPortTaken
	}
	return err
}

// SetVhostApp replaces what an app vhost runs. A port another app has is ErrPortTaken.
func (s *Store) SetVhostApp(ctx context.Context, n int, a App) error {
	args, env, networks, err := appJSON(a)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE vhost_apps SET program = ?, port = ?, args = ?, env = ?, networks = ?, started = ?
		WHERE vhost_n = ?`, a.Program, a.Port, args, env, networks, a.Started, n)
	if isConstraint(err) {
		return ErrPortTaken
	}
	return affectedOne(res, err, fmt.Sprintf("app vhost %d", n))
}

// AppPort is the port of one app vhost.
type AppPort struct {
	N    int
	Port int
}

// AppPorts returns the app vhosts' ports in order, leaving out vhosts being deleted.
func (s *Store) AppPorts(ctx context.Context) ([]AppPort, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.vhost_n, a.port FROM vhost_apps a JOIN vhosts v ON v.n = a.vhost_n
		WHERE v.status <> ? ORDER BY a.port`, VhostDeleting)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppPort
	for rows.Next() {
		var p AppPort
		if err := rows.Scan(&p.N, &p.Port); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// appColumns are the columns of a vhost_apps row joined to its vhost, NULL for other kinds.
type appColumns struct {
	program, args, env, networks sql.NullString
	port                         sql.NullInt64
	started                      sql.NullBool
}

func (c appColumns) app() (*App, error) {
	a := &App{Program: c.program.String, Port: int(c.port.Int64), Started: c.started.Bool}
	for _, f := range []struct {
		name, data string
		into       any
	}{{"arguments", c.args.String, &a.Args}, {"environment", c.env.String, &a.Env}, {"networks", c.networks.String, &a.Networks}} {
		// The error leaves the data out: an environment may hold secrets.
		if json.Unmarshal([]byte(f.data), f.into) != nil {
			return nil, fmt.Errorf("the app's stored %s cannot be read", f.name)
		}
	}
	return a, nil
}
