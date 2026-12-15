package ops

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// RestoredAccounts counts the password hashes backup.restore-accounts put back, and names the
// accounts it skipped because state.db does not know them or their hash is malformed.
type RestoredAccounts struct {
	SFTP    int      `json:"sftp"`
	MariaDB int      `json:"mariadb"`
	Skipped []string `json:"skipped,omitempty"`
}

// registerRestoreAccounts adds backup.restore-accounts, which restore-server calls once the
// agent runs again on the restored state.db.
func registerRestoreAccounts(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "backup.restore-accounts", Class: agent.ClassRoot, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[Accounts](c)
		if err != nil {
			return nil, err
		}
		return restoreAccounts(ctx, store, h, args)
	}})
}

// restoreAccounts puts back the password hashes of a server backup, but only for accounts
// state.db knows: a backup is checked again here, since a tampered one must not reach chpasswd
// or MariaDB with a name or hash of its choosing.
func restoreAccounts(ctx context.Context, store *state.Store, h *Host, a Accounts) (RestoredAccounts, error) {
	var out RestoredAccounts
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return out, err
	}
	sftp := map[string]bool{}
	primary := map[string]bool{}
	extra := map[string]bool{}
	for _, v := range vhosts {
		if !v.HasFiles() {
			continue
		}
		acc, err := store.AccessAccountOf(ctx, v.N)
		switch {
		case errors.Is(err, state.ErrNotFound):
		case err != nil:
			return out, err
		default:
			sftp[acc.Name] = true
		}
		if v.IsRedirect() {
			continue
		}
		primary[v.ID] = true
		users, err := store.ListDBUsers(ctx, v.N)
		if err != nil {
			return out, err
		}
		for _, u := range users {
			extra[u.Name] = true
		}
	}

	var lines strings.Builder
	for _, name := range sortedKeys(a.SFTP) {
		hash := a.SFTP[name]
		if !sftp[name] || !shadowHash.MatchString(hash) || strings.ContainsAny(name, ":\n") {
			out.Skipped = append(out.Skipped, "sftp:"+name)
			continue
		}
		lines.WriteString(name + ":" + hash + "\n")
		out.SFTP++
	}
	if out.SFTP > 0 {
		if _, err := h.Run.Run(ctx, []string{chpasswd, "-e"}, system.Opts{Stdin: strings.NewReader(lines.String())}); err != nil {
			return out, h.applyFailed("restoring SFTP passwords", err)
		}
	}

	for _, name := range sortedKeys(a.MariaDB) {
		hash := a.MariaDB[name]
		var sql string
		var err error
		switch {
		case primary[name]:
			sql, err = mariadb.SetPrimaryHash(name, hash)
		case extra[name]:
			sql, err = mariadb.SetHash(name, hash)
		default:
			err = mariadb.ErrInvalidName
		}
		if err != nil {
			out.Skipped = append(out.Skipped, "mariadb:"+name)
			continue
		}
		if _, err := h.db().Exec(ctx, sql); err != nil {
			return out, h.applyFailed("restoring the password of "+name, err)
		}
		out.MariaDB++
	}
	if err := syncRemoteIfAny(ctx, store, h); err != nil {
		return out, err
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
