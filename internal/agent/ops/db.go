package ops

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// DBArgs name a database or extra DB user of a vhost by suffix.
type DBArgs struct {
	VhostID string `json:"vhost_id"`
	Suffix  string `json:"suffix"`
}

// DBUserCreateArgs are the arguments of dbuser.create.
type DBUserCreateArgs struct {
	VhostID string             `json:"vhost_id"`
	Suffix  string             `json:"suffix"`
	Grants  mariadb.Privileges `json:"grants"`
}

// DatabaseResult names a database.
type DatabaseResult struct {
	Database string `json:"database"`
}

// DBCredentials carry a DB user's new password back to its owner, once.
type DBCredentials struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

func (h *Host) db() mariadb.Client { return mariadb.Client{Run: h.Run} }

// registerDatabases adds db.create, db.delete, dbuser.create, dbuser.delete, and
// dbuser.password.reset.
func registerDatabases(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "db.create", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBArgs](c)
		if err != nil {
			return nil, err
		}
		return createDatabase(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "db.delete", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteDatabase(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "dbuser.connections", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadVhost(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return userConnections(ctx, store, h, sv)
	}})
	r.Register(agent.Op{Name: "dbuser.create", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBUserCreateArgs](c)
		if err != nil {
			return nil, err
		}
		return createDBUser(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "dbuser.delete", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteDBUser(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "dbuser.password.reset", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBArgs](c)
		if err != nil {
			return nil, err
		}
		return resetDBPassword(ctx, store, h, c.Actor, args)
	}})
}

// usableVhost loads a site the actor may change and takes the host lock; the caller must
// unlock. Vhosts being created or deleted are refused.
func usableVhost(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadSite(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	return lockUsable(ctx, store, h, sv)
}

// usableFiles is usableVhost for operations on a vhost's files, which a redirect has while its
// private space is on.
func usableFiles(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadVhost(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	sv, err = lockUsable(ctx, store, h, sv)
	if err != nil {
		return state.Vhost{}, err
	}
	if !sv.HasFiles() {
		h.mu.Unlock()
		return state.Vhost{}, api.Errorf(api.CodeConflict, "redirect %s has no private space", sv.ID)
	}
	return sv, nil
}

// lockUsable takes the host lock and rereads sv, refusing a vhost being created or deleted.
func lockUsable(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) (state.Vhost, error) {
	sv, err := lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return state.Vhost{}, err
	}
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		h.mu.Unlock()
		return state.Vhost{}, api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	return sv, nil
}

func invalidArg(err error) error {
	if err == nil {
		return nil
	}
	return api.Errorf(api.CodeInvalidArgument, "%v", err)
}

func createDatabase(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBArgs) (any, error) {
	name, err := validate.DatabaseName(args.VhostID, args.Suffix)
	if err != nil {
		return nil, invalidArg(err)
	}
	sql, err := mariadb.CreateDatabase(name, args.VhostID)
	if err != nil {
		return nil, invalidArg(err)
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer h.mu.Unlock()
	if err := store.CreateDatabase(ctx, sv.N, name); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return nil, api.Errorf(api.CodeConflict, "database %s exists", name)
		}
		return nil, err
	}
	if _, err := h.db().Exec(ctx, sql); err != nil {
		if drop, derr := mariadb.DropDatabase(name); derr == nil {
			if _, derr := h.db().Exec(ctx, drop); derr != nil {
				h.logger().Error("dropping a half-created database failed", "err", derr)
			}
		}
		if derr := store.DeleteDatabase(ctx, name); derr != nil {
			h.logger().Error("forgetting a failed database failed", "err", derr)
		}
		return nil, h.applyFailed("creating database "+name, err)
	}
	return DatabaseResult{Database: name}, nil
}

func deleteDatabase(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBArgs) error {
	name, err := validate.DatabaseName(args.VhostID, args.Suffix)
	if err != nil {
		return invalidArg(err)
	}
	drop, err := mariadb.DropDatabase(name)
	if err != nil {
		return invalidArg(err)
	}
	revoke, err := mariadb.RevokeDatabase(name, args.VhostID)
	if err != nil {
		return invalidArg(err)
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if n, err := store.DatabaseVhost(ctx, name); err != nil || n != sv.N {
		return api.Errorf(api.CodeNotFound, "database %s not found", name)
	}
	if _, err := h.db().Exec(ctx, drop); err != nil {
		return h.applyFailed("dropping database "+name, err)
	}
	if err := h.db().ExecEach(ctx, revoke, mariadb.NoSuchGrant, mariadb.NoSuchTableGrant); err != nil {
		return h.applyFailed("revoking grants on "+name, err)
	}
	return store.DeleteDatabase(ctx, name)
}

func createDBUser(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBUserCreateArgs) (any, error) {
	name, err := validate.DBUserName(args.VhostID, args.Suffix)
	if err != nil {
		return nil, invalidArg(err)
	}
	password, err := mariadb.NewPassword()
	if err != nil {
		return nil, err
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer h.mu.Unlock()
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return nil, err
	}
	sql, err := mariadb.CreateUser(name, sv.ID, password, args.Grants, limits.MaxUserConnections)
	if err != nil {
		return nil, api.Errorf(api.CodeInvalidArgument, "grants must be %q or %q", mariadb.PrivilegesAll, mariadb.PrivilegesRead)
	}
	if err := store.CreateDBUser(ctx, sv.N, name, string(args.Grants)); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return nil, api.Errorf(api.CodeConflict, "DB user %s exists", name)
		}
		return nil, err
	}
	if _, err := h.db().Exec(ctx, sql); err != nil {
		if drop, derr := mariadb.DropUsers(name); derr == nil {
			if _, derr := h.db().Exec(ctx, drop); derr != nil {
				h.logger().Error("dropping a half-created DB user failed", "err", derr)
			}
		}
		if derr := store.DeleteDBUser(ctx, name); derr != nil {
			h.logger().Error("forgetting a failed DB user failed", "err", derr)
		}
		return nil, h.applyFailed("creating DB user "+name, err)
	}
	return DBCredentials{User: name, Password: password}, nil
}

func deleteDBUser(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBArgs) error {
	name, err := validate.DBUserName(args.VhostID, args.Suffix)
	if err != nil {
		return invalidArg(err)
	}
	drop, err := mariadb.DropUsers(name)
	if err != nil {
		return invalidArg(err)
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	u, err := store.GetDBUser(ctx, name)
	if err != nil || u.VhostN != sv.N {
		return api.Errorf(api.CodeNotFound, "DB user %s not found", name)
	}
	if _, err := h.db().Exec(ctx, drop); err != nil {
		return h.applyFailed("dropping DB user "+name, err)
	}
	if err := store.DeleteDBUser(ctx, name); err != nil {
		return err
	}
	if u.Remote {
		return syncRemoteAccounts(ctx, store, h)
	}
	return nil
}

// resetDBPassword sets a new password for an extra DB user, or for the vhost's primary user
// when the suffix is empty.
func resetDBPassword(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBArgs) (any, error) {
	name := args.VhostID
	if args.Suffix != "" {
		var err error
		if name, err = validate.DBUserName(args.VhostID, args.Suffix); err != nil {
			return nil, invalidArg(err)
		}
	} else if _, err := validate.VhostID(args.VhostID); err != nil {
		return nil, invalidArg(err)
	}
	password, err := mariadb.NewPassword()
	if err != nil {
		return nil, err
	}
	var sql string
	if args.Suffix == "" {
		sql, err = mariadb.SetPrimaryPassword(name, password)
	} else {
		sql, err = mariadb.SetPassword(name, password)
	}
	if err != nil {
		return nil, invalidArg(err)
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer h.mu.Unlock()
	remote := false
	if args.Suffix != "" {
		u, err := store.GetDBUser(ctx, name)
		if err != nil || u.VhostN != sv.N {
			return nil, api.Errorf(api.CodeNotFound, "DB user %s not found", name)
		}
		remote = u.Remote
	}
	if _, err := h.db().Exec(ctx, sql); err != nil {
		return nil, h.applyFailed("setting the password of "+name, err)
	}
	if remote {
		if err := syncRemoteAccounts(ctx, store, h); err != nil {
			return nil, err
		}
	}
	return DBCredentials{User: name, Password: password}, nil
}

// createPrimaryDBUser creates the vhost's primary DB user during vhost.create. Its password
// is discarded; the owner gets one through dbuser.password.reset.
func createPrimaryDBUser(ctx context.Context, h *Host, undo *rollback, vhostID string, maxConnections int) error {
	password, err := mariadb.NewPassword()
	if err != nil {
		return err
	}
	sql, err := mariadb.CreatePrimaryUser(vhostID, password, maxConnections)
	if err != nil {
		return err
	}
	drop, err := mariadb.DropUsers(vhostID)
	if err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		_, err := h.db().Exec(ctx, drop)
		return err
	})
	if _, err := h.db().Exec(ctx, sql); err != nil {
		return h.applyFailed("creating the primary DB user", err)
	}
	return nil
}

// dropVhostDatabases drops every database, DB user and phpMyAdmin sign-in of a vhost during
// vhost.delete. Each statement tolerates objects already gone, so a rerun is harmless.
func dropVhostDatabases(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) error {
	pmaUsers, err := store.ListPMAUsers(ctx, sv.N, time.Time{})
	if err != nil {
		return err
	}
	if err := dropPMAUsers(ctx, store, h, pmaUsers); err != nil {
		return h.applyFailed("dropping phpMyAdmin accounts", err)
	}
	dbs, err := store.ListDatabases(ctx, sv.N)
	if err != nil {
		return err
	}
	users, err := store.ListDBUsers(ctx, sv.N)
	if err != nil {
		return err
	}
	names := []string{sv.ID}
	remote := false
	for _, u := range users {
		names = append(names, u.Name)
		remote = remote || u.Remote
	}
	if remote {
		if err := dropRemoteAccountsOf(ctx, h, names); err != nil {
			return err
		}
	}
	sql, err := mariadb.DropUsers(names...)
	if err != nil {
		return err
	}
	if len(dbs) > 0 {
		dropDBs, err := mariadb.DropDatabases(dbs...)
		if err != nil {
			return err
		}
		sql = dropDBs + sql
	}
	if _, err := h.db().Exec(ctx, sql); err != nil {
		return h.applyFailed("dropping databases and DB users", err)
	}
	return nil
}

// createVhostDatabase creates the empty database a vhost asked for at creation, within the
// owner's limit. The vhost's rollback drops it again; its state row goes with the vhost.
func createVhostDatabase(ctx context.Context, store *state.Store, h *Host, undo *rollback, sv state.Vhost, suffix string) error {
	name, err := validate.DatabaseName(sv.ID, suffix)
	if err != nil {
		return invalidArg(err)
	}
	sql, err := mariadb.CreateDatabase(name, sv.ID)
	if err != nil {
		return invalidArg(err)
	}
	drop, err := mariadb.DropDatabase(name)
	if err != nil {
		return err
	}
	if err := store.CreateDatabase(ctx, sv.N, name); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		_, err := h.db().Exec(ctx, drop)
		return err
	})
	if _, err := h.db().Exec(ctx, sql); err != nil {
		return h.applyFailed("creating database "+name, err)
	}
	return nil
}

// Connections are a DB user's open connections and the most MariaDB allows it; Limit 0 means
// only the server-wide limit applies.
type Connections struct {
	Open  int `json:"open"`
	Limit int `json:"limit"`
}

// userConnections reports connections for the vhost's primary user and its extra DB users.
func userConnections(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) (map[string]Connections, error) {
	users, err := store.ListDBUsers(ctx, sv.N)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{sv.ID: true}
	for _, u := range users {
		known[u.Name] = true
	}
	sql, err := mariadb.Connections(sv.ID)
	if err != nil {
		return nil, err
	}
	rows, err := h.db().Query(ctx, sql)
	if err != nil {
		return nil, h.applyFailed("reading DB connections", err)
	}
	out := make(map[string]Connections, len(known))
	for _, row := range rows {
		if len(row) != 3 {
			return nil, fmt.Errorf("unexpected connections row %q", row)
		}
		if !known[row[0]] {
			continue
		}
		limit, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, fmt.Errorf("connection limit %q: %w", row[1], err)
		}
		open, err := strconv.Atoi(row[2])
		if err != nil {
			return nil, fmt.Errorf("open connections %q: %w", row[2], err)
		}
		out[row[0]] = Connections{Open: open, Limit: limit}
	}
	return out, nil
}

// alignConnectionLimits gives the vhost's DB users the owner's connection limit, which
// MariaDB otherwise keeps from CREATE USER. It returns the users it changed; the caller holds
// h.mu.
func alignConnectionLimits(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, limit int) ([]string, error) {
	current, err := userConnections(ctx, store, h, sv)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, name := range slices.Sorted(maps.Keys(current)) {
		if current[name].Limit == limit {
			continue
		}
		sql, err := mariadb.SetMaxConnections(name, limit)
		if err != nil {
			return changed, err
		}
		if _, err := h.db().Exec(ctx, sql); err != nil {
			return changed, h.applyFailed("setting the connection limit of "+name, err)
		}
		changed = append(changed, name)
	}
	return changed, nil
}
