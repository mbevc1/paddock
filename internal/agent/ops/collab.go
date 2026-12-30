package ops

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// collaborator returns the actor's user ID when they are a collaborator, and 0 for an owner's
// primary user, an admin, or anyone of an owner the panel has not synced.
func collaborator(ctx context.Context, store *state.Store, a *api.Actor) (int64, error) {
	if a == nil || a.Role != api.RoleOwner || a.ImpersonatedBy != 0 {
		return 0, nil
	}
	acc, err := store.OwnerUserAccess(ctx, a.OwnerID, a.UserID)
	if err != nil || !acc.Synced || acc.Primary {
		return 0, err
	}
	return a.UserID, nil
}

// grantFilter returns nil when the actor sees all of an owner's vhosts, and otherwise whether
// a vhost is granted to the collaborator.
func grantFilter(ctx context.Context, store *state.Store, a *api.Actor) (func(n int) bool, error) {
	id, err := collaborator(ctx, store, a)
	if err != nil || id == 0 {
		return nil, err
	}
	granted, err := store.GrantedVhosts(ctx, id)
	if err != nil {
		return nil, err
	}
	set := map[int]bool{}
	for _, n := range granted {
		set[n] = true
	}
	return func(n int) bool { return set[n] }, nil
}

// grantedIDs is grantFilter by vhost ID; anything that names no vhost, such as a library, is
// not granted.
func grantedIDs(ctx context.Context, store *state.Store, a *api.Actor) (func(id string) bool, error) {
	f, err := grantFilter(ctx, store, a)
	if err != nil || f == nil {
		return nil, err
	}
	return func(id string) bool {
		n, err := validate.VhostID(id)
		return err == nil && f(n)
	}, nil
}

// OwnerUsersSyncArgs are the arguments of owner.users.sync: each owner's users as web.db holds
// them.
type OwnerUsersSyncArgs struct {
	Owners []OwnerUsersSync `json:"owners"`
}

// OwnerUsersSync is one owner's users.
type OwnerUsersSync struct {
	OwnerID int64            `json:"owner_id"`
	Primary int64            `json:"primary_user_id"`
	Users   []OwnerUserState `json:"users"`
}

// OwnerUserState is one owner user's ID and whether they are disabled on their own.
type OwnerUserState struct {
	ID       int64 `json:"id"`
	Disabled bool  `json:"disabled,omitempty"`
}

// UserGrants are the vhosts granted to one collaborator.
type UserGrants struct {
	UserID   int64    `json:"user_id"`
	VhostIDs []string `json:"vhost_ids"`
}

// OwnerUserGrantsArgs are the arguments of owner.user.grants.set.
type OwnerUserGrantsArgs struct {
	OwnerUserArgs
	VhostIDs []string `json:"vhost_ids"`
}

// RegisterCollaborators adds the operations that keep the agent's copy of owner users and the
// vhosts granted to collaborators.
func RegisterCollaborators(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.users.sync", Class: agent.ClassSystem, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUsersSyncArgs](c)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, o := range args.Owners {
			if err := checkOwnerID(o.OwnerID); err != nil {
				return nil, err
			}
			users := make([]state.OwnerUser, len(o.Users))
			for i, u := range o.Users {
				users[i] = state.OwnerUser{ID: u.ID, Disabled: u.Disabled}
			}
			err := store.SyncOwnerUsers(ctx, o.OwnerID, o.Primary, users)
			if errors.Is(err, state.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, api.Errorf(api.CodeInvalidArgument, "owner %d: %v", o.OwnerID, err)
			}
			if err := rewriteOwnerKeys(ctx, store, h, o.OwnerID); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}})
	r.Register(agent.Op{Name: "owner.grants", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerIDArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		return ownerGrants(ctx, store, args.OwnerID)
	}})
	r.Register(agent.Op{Name: "owner.user.grants.set", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUserGrantsArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerUser(ctx, store, args.OwnerUserArgs); err != nil {
			return nil, err
		}
		_, err = setGrants(ctx, store, h, args.OwnerID, args.UserID, args.VhostIDs)
		return nil, err
	}})
}

// setGrants replaces the vhosts a collaborator reaches, rewrites the SSH keys of those taken
// away, and reports whether anything changed.
func setGrants(ctx context.Context, store *state.Store, h *Host, ownerID, userID int64, vhostIDs []string) (bool, error) {
	ns := make([]int, 0, len(vhostIDs))
	for _, id := range vhostIDs {
		n, err := validate.VhostID(id)
		if err != nil {
			return false, invalidArg(err)
		}
		ns = append(ns, n)
	}
	slices.Sort(ns)
	ns = slices.Compact(ns)
	h.mu.Lock()
	defer h.mu.Unlock()
	old, err := store.GrantedVhosts(ctx, userID)
	if err != nil {
		return false, err
	}
	revoked, err := store.SetGrants(ctx, ownerID, userID, ns)
	switch {
	case errors.Is(err, state.ErrNotFound):
		return false, api.Errorf(api.CodeNotFound, "%v", err)
	case errors.Is(err, state.ErrConflict):
		return false, api.Errorf(api.CodeConflict, "%v", err)
	case err != nil:
		return false, err
	}
	for _, n := range revoked {
		if err := rewriteVhostKeys(ctx, store, h, n); err != nil {
			return false, err
		}
	}
	return !slices.Equal(old, ns), nil
}

// ownerGrants returns the vhosts granted to each of an owner's collaborators, by user ID.
func ownerGrants(ctx context.Context, store *state.Store, ownerID int64) ([]UserGrants, error) {
	grants, err := store.OwnerGrants(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	out := []UserGrants{}
	for user, ids := range grants {
		out = append(out, UserGrants{UserID: user, VhostIDs: ids})
	}
	slices.SortFunc(out, func(a, b UserGrants) int { return cmp.Compare(a.UserID, b.UserID) })
	return out, nil
}

// rewriteOwnerKeys renders the authorized_keys file of each of the owner's vhosts with an
// access account, so a collaborator's keys follow their state. The caller holds h.mu.
func rewriteOwnerKeys(ctx context.Context, store *state.Store, h *Host, ownerID int64) error {
	vhosts, err := store.ListVhosts(ctx, ownerID)
	if err != nil {
		return err
	}
	for _, v := range vhosts {
		if err := rewriteVhostKeys(ctx, store, h, v.N); err != nil {
			return err
		}
	}
	return nil
}

// rewriteVhostKeys renders vhost n's authorized_keys file when it has an access account. The
// caller holds h.mu.
func rewriteVhostKeys(ctx context.Context, store *state.Store, h *Host, n int) error {
	if _, err := store.AccessAccountOf(ctx, n); errors.Is(err, state.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	sv, err := store.GetVhost(ctx, n)
	if err != nil {
		return err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	_, err = writeAuthorizedKeys(ctx, store, h, v)
	return err
}
