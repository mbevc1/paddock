package ops

import (
	"context"
	"slices"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// DBUserRemoteArgs turns remote access for an extra DB user on or off.
type DBUserRemoteArgs struct {
	VhostID string `json:"vhost_id"`
	Suffix  string `json:"suffix"`
	Remote  bool   `json:"remote"`
}

func registerDBRemote(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "dbuser.remote.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBUserRemoteArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setDBUserRemote(ctx, store, h, args)
	}})
}

func setDBUserRemote(ctx context.Context, store *state.Store, h *Host, args DBUserRemoteArgs) error {
	name, err := validate.DBUserName(args.VhostID, args.Suffix)
	if err != nil {
		return invalidArg(err)
	}
	n, err := validate.VhostID(args.VhostID)
	if err != nil {
		return invalidArg(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	u, err := store.GetDBUser(ctx, name)
	if err != nil || u.VhostN != n {
		return api.Errorf(api.CodeNotFound, "DB user %s not found", name)
	}
	if u.Remote == args.Remote {
		return nil
	}
	if err := store.SetDBUserRemote(ctx, name, args.Remote); err != nil {
		return err
	}
	if err := syncRemoteAccounts(ctx, store, h); err != nil {
		if rerr := store.SetDBUserRemote(ctx, name, u.Remote); rerr != nil {
			h.logger().Error("restoring the remote access flag failed", "user", name, "err", rerr)
		} else if serr := syncRemoteAccounts(ctx, store, h); serr != nil {
			h.logger().Error("restoring the remote accounts failed", "err", serr)
		}
		return err
	}
	return nil
}

// remoteHosts returns the networks of the enabled listen addresses in MariaDB's host form.
func remoteHosts(ctx context.Context, store *state.Store) ([]string, error) {
	addrs, err := store.DBListen(ctx)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, a := range addrs {
		if a.Disabled {
			continue
		}
		for _, n := range a.Networks {
			host, err := validate.Netmask(n)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(hosts, host) {
				hosts = append(hosts, host)
			}
		}
	}
	slices.Sort(hosts)
	return hosts, nil
}

// syncRemoteIfAny syncs the remote access accounts when some DB user has remote access, for
// changes that alter existing accounts but never leave one behind.
func syncRemoteIfAny(ctx context.Context, store *state.Store, h *Host) error {
	users, err := store.ListRemoteDBUsers(ctx)
	if err != nil || len(users) == 0 {
		return err
	}
	return syncRemoteAccounts(ctx, store, h)
}

// syncRemoteAccounts makes MariaDB's remote access accounts match state: one per remote user and
// enabled listen network, with the local account's password hash, privileges and connection
// limit, and without writes while the owner is over their disk limit. Accounts of that shape
// that state does not call for are dropped. The caller holds h.mu.
func syncRemoteAccounts(ctx context.Context, store *state.Store, h *Host) error {
	hosts, err := remoteHosts(ctx, store)
	if err != nil {
		return err
	}
	users, err := store.ListRemoteDBUsers(ctx)
	if err != nil {
		return err
	}
	db := h.db()
	rows, err := db.Query(ctx, mariadb.RemoteAccounts())
	if err != nil {
		return h.applyFailed("reading MariaDB's remote accounts", err)
	}
	existing := map[[2]string]bool{}
	for _, r := range rows {
		if len(r) == 2 && mariadb.IsRemoteAccount(r[0], r[1]) {
			existing[[2]string{r[0], r[1]}] = true
		}
	}
	want := map[[2]string]bool{}
	var stmts []string
	if len(users) > 0 && len(hosts) > 0 {
		hashes := map[string]string{}
		rows, err := db.Query(ctx, mariadb.ExtraUserHashes())
		if err != nil {
			return h.applyFailed("reading DB users' password hashes", err)
		}
		for _, r := range rows {
			if len(r) == 2 {
				hashes[r[0]] = r[1]
			}
		}
		for _, u := range users {
			hash, ok := hashes[u.Name]
			if !ok {
				h.logger().Warn("a remote DB user has no local account", "user", u.Name)
				continue
			}
			base, err := remoteUserBase(ctx, store, u, hash)
			if err != nil {
				return err
			}
			for _, host := range hosts {
				ru := base
				ru.Host = host
				key := [2]string{u.Name, host}
				want[key] = true
				var more []string
				if existing[key] {
					more, err = mariadb.UpdateRemoteUser(ru)
				} else {
					more, err = mariadb.CreateRemoteUser(ru)
				}
				if err != nil {
					return err
				}
				stmts = append(stmts, more...)
			}
		}
	}
	var drops []string
	for key := range existing {
		if want[key] {
			continue
		}
		drop, err := mariadb.DropRemoteUser(key[0], key[1])
		if err != nil {
			return err
		}
		drops = append(drops, drop)
	}
	slices.Sort(drops)
	if err := db.ExecEach(ctx, append(drops, stmts...), mariadb.NoSuchGrant, mariadb.NoSuchTableGrant); err != nil {
		return h.applyFailed("changing the remote DB accounts", err)
	}
	return nil
}

func remoteUserBase(ctx context.Context, store *state.Store, u state.DBUser, hash string) (mariadb.RemoteUser, error) {
	sv, err := store.GetVhost(ctx, u.VhostN)
	if err != nil {
		return mariadb.RemoteUser{}, err
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return mariadb.RemoteUser{}, err
	}
	q, err := store.GetQuotaState(ctx, sv.OwnerID)
	if err != nil {
		return mariadb.RemoteUser{}, err
	}
	return mariadb.RemoteUser{Name: u.Name, VhostID: sv.ID, Hash: hash, Privileges: mariadb.Privileges(u.Grants),
		MaxConnections: limits.MaxUserConnections, WritesRevoked: q.Enforced}, nil
}

// dropRemoteAccountsOf drops the remote access accounts of the named users, for a vhost being
// deleted, whose users state still lists.
func dropRemoteAccountsOf(ctx context.Context, h *Host, names []string) error {
	rows, err := h.db().Query(ctx, mariadb.RemoteAccounts())
	if err != nil {
		return h.applyFailed("reading MariaDB's remote accounts", err)
	}
	var drops []string
	for _, r := range rows {
		if len(r) != 2 || !mariadb.IsRemoteAccount(r[0], r[1]) || !slices.Contains(names, r[0]) {
			continue
		}
		drop, err := mariadb.DropRemoteUser(r[0], r[1])
		if err != nil {
			return err
		}
		drops = append(drops, drop)
	}
	if err := h.db().ExecEach(ctx, drops); err != nil {
		return h.applyFailed("dropping remote DB accounts", err)
	}
	return nil
}
