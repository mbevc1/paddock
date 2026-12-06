package ops

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// usermodNoSuchUser is usermod's exit code when the user does not exist.
const usermodNoSuchUser = 6

// OwnerAccountArgs name an owner by its name and, on create, the account's first keys.
type OwnerAccountArgs struct {
	Owner string   `json:"owner"`
	Keys  []string `json:"keys,omitempty"`
}

// OwnerAccountView is an owner's SFTP account (§19.1).
type OwnerAccountView struct {
	Owner   string `json:"owner"`
	OwnerID int64  `json:"owner_id"`
	Account string `json:"account"`
	UID     int    `json:"uid"`
	Keys    int    `json:"keys"`
}

// registerOwnerAccounts adds owner.account.create and owner.account.delete, for root.
func registerOwnerAccounts(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.account.create", Class: agent.ClassRoot, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return createOwnerAccount(ctx, store, h, args)
	}})
	r.Register(agent.Op{Name: "owner.account.delete", Class: agent.ClassRoot, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteOwnerAccount(ctx, store, h, args.Owner)
	}})
}

func ownerNamed(ctx context.Context, store *state.Store, name string) (state.Owner, error) {
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return state.Owner{}, err
	}
	i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.Name == name })
	if i < 0 {
		return state.Owner{}, api.Errorf(api.CodeNotFound, "owner %q not found", name)
	}
	return owners[i], nil
}

// createOwnerAccount adds the owner's Linux user in paddock-sftp, locked when the owner is
// disabled, its jail with the owner's vhosts mounted (§19.2), keys and login slice. Every step
// is undone on failure.
func createOwnerAccount(ctx context.Context, store *state.Store, h *Host, args OwnerAccountArgs) (OwnerAccountView, error) {
	type key struct{ line, fp string }
	keys := make([]key, 0, len(args.Keys))
	for _, k := range args.Keys {
		line, fp, err := canonicalKey(k)
		if err != nil {
			return OwnerAccountView{}, err
		}
		keys = append(keys, key{line, fp})
	}
	o, err := ownerNamed(ctx, store, args.Owner)
	if err != nil {
		return OwnerAccountView{}, err
	}
	name, uid, err := validate.OwnerAccount(o.ID)
	if err != nil {
		return OwnerAccountView{}, invalidArg(err)
	}
	limits, err := store.GetLimits(ctx, o.ID)
	if err != nil {
		return OwnerAccountView{}, err
	}
	l, err := render.NewLimits(o.ID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return OwnerAccountView{}, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if err := store.CreateOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrConflict) {
		return OwnerAccountView{}, api.Errorf(api.CodeConflict, "owner %q already has an SFTP account", o.Name)
	} else if err != nil {
		return OwnerAccountView{}, err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return store.DeleteOwnerAccount(ctx, o.ID) })
	fail := func(err error) (OwnerAccountView, error) {
		undo.run(ctx)
		return OwnerAccountView{}, err
	}
	step := func(what string, argv ...string) error {
		if err := h.run(ctx, argv...); err != nil {
			return h.applyFailed(what, err)
		}
		return nil
	}

	lines := make([]string, len(keys))
	for i, k := range keys {
		if err := store.AddOwnerAccountKey(ctx, o.ID, k.line, k.fp); err != nil && !errors.Is(err, state.ErrConflict) {
			return fail(err)
		}
		lines[i] = k.line
	}

	id := strconv.Itoa(uid)
	if err := step("creating group "+name, groupadd, "-g", id, name); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, groupdel, name); err != nil && exitCode(err) != groupdelNoSuchGrp {
			return err
		}
		return nil
	})
	// No subordinate ID ranges: they would overlap vhost and owner IDs.
	if err := step("creating user "+name, useradd, "-u", id, "-g", id, "-G", accessGroups(o.Disabled), "-M",
		"-d", BaseJail+"/"+name, "-s", "/sbin/nologin", "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0", name); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, userdel, name); err != nil {
			return err
		}
		return h.FS.RemoveTree(BaseMailSpool, name)
	})

	if err := h.FS.Mkdir(BaseJail, name, 0o755, 0, 0); err != nil {
		return fail(h.applyFailed("creating the jail", err))
	}
	undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseJail, name) })

	for _, build := range []func() (render.File, error){
		func() (render.File, error) { return render.OwnerAuthorizedKeys(o.ID, lines) },
		func() (render.File, error) { return render.OwnerUserSliceDropIn(l) },
	} {
		f, err := build()
		if err != nil {
			return fail(err)
		}
		change, err := h.Files.Write(f)
		if err != nil {
			return fail(h.applyFailed("writing "+f.Path, err))
		}
		undo.add(func(context.Context) error { return change.Restore() })
	}

	userUnit := "user@" + id + ".service"
	if err := step("masking "+userUnit, systemctl, "mask", userUnit); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "unmask", userUnit) })
	if err := step("reloading systemd", systemctl, "daemon-reload"); err != nil {
		return fail(err)
	}
	undo.add(func(context.Context) error { return unmountOwnerJail(h, name) })
	if err := syncOwnerJail(ctx, store, h, o.ID); err != nil {
		return fail(err)
	}
	return OwnerAccountView{Owner: o.Name, OwnerID: o.ID, Account: name, UID: uid, Keys: len(lines)}, nil
}

// deleteOwnerAccount ends the account's sessions and removes its jail, user, keys, mail spool
// and login slice. Each step accepts work already done, so a rerun finishes an interrupted
// delete.
func deleteOwnerAccount(ctx context.Context, store *state.Store, h *Host, owner string) error {
	o, err := ownerNamed(ctx, store, owner)
	if err != nil {
		return err
	}
	name, uid, err := validate.OwnerAccount(o.ID)
	if err != nil {
		return invalidArg(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := store.GetOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "owner %q has no SFTP account", o.Name)
	} else if err != nil {
		return err
	}
	if err := h.run(ctx, usermod, "-s", "/sbin/nologin", "-G", "", "-L", name); err != nil && exitCode(err) != usermodNoSuchUser {
		return h.applyFailed("locking "+name, err)
	}
	if err := endSessionsOf(ctx, h, uid, name); err != nil {
		return err
	}
	if err := unmountOwnerJail(h, name); err != nil {
		return err
	}
	if err := h.FS.RemoveTree(BaseJail, name); err != nil {
		return h.applyFailed("removing the jail of "+name, err)
	}
	if err := h.run(ctx, userdel, name); err != nil && exitCode(err) != userdelNoSuchUser {
		return h.applyFailed("removing user "+name, err)
	}
	if err := h.run(ctx, groupdel, name); err != nil && exitCode(err) != groupdelNoSuchGrp {
		return h.applyFailed("removing group "+name, err)
	}
	if err := h.FS.RemoveTree(BaseMailSpool, name); err != nil {
		return h.applyFailed("removing the mail spool of "+name, err)
	}
	for _, f := range []string{"/etc/ssh/authorized_keys/" + name, "/etc/systemd/system/user-" + strconv.Itoa(uid) + ".slice.d/limits.conf"} {
		if _, err := h.Files.Remove(f); err != nil {
			return h.applyFailed("removing "+f, err)
		}
	}
	if err := h.run(ctx, systemctl, "unmask", "user@"+strconv.Itoa(uid)+".service"); err != nil {
		return h.applyFailed("unmasking user@"+strconv.Itoa(uid)+".service", err)
	}
	if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
		return h.applyFailed("reloading systemd", err)
	}
	return store.DeleteOwnerAccount(ctx, o.ID)
}
