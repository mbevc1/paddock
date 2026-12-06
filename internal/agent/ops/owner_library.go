package ops

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// libraryBase holds the owners' libraries below BaseWWW, on the file system with project quotas.
const libraryBase = "lib"

// registerOwnerLibraries adds owner.library.enable and owner.library.disable (§19.3).
func registerOwnerLibraries(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.library.enable", Class: agent.ClassOwner, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, enableOwnerLibrary(ctx, store, h, c.Actor, args.OwnerID)
	}})
	r.Register(agent.Op{Name: "owner.library.disable", Class: agent.ClassOwner, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, disableOwnerLibrary(ctx, store, h, c.Actor, args.OwnerID)
	}})
}

// enableOwnerLibrary makes the owner's library folder, owned by the owner account, with its own
// XFS project limited to the owner's disk_mb, and mounts it at lib/ in the account's jail. Every
// step is undone on failure. The owner account is the library's only writer, so it must exist.
func enableOwnerLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) error {
	o, account, uid, err := accountOwner(ctx, store, actor, "", ownerID)
	if err != nil {
		return err
	}
	dir, project, err := validate.OwnerLibrary(o.ID)
	if err != nil {
		return invalidArg(err)
	}
	limits, err := store.GetLimits(ctx, o.ID)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := store.GetOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeConflict, "create the SFTP account first: it is the library's only writer")
	} else if err != nil {
		return err
	}
	if q, err := store.GetQuotaState(ctx, o.ID); err != nil {
		return err
	} else if q.Enforced {
		return api.Errorf(api.CodeConflict, "the disk limit is reached; free space before creating the library")
	}
	if err := store.CreateOwnerLibrary(ctx, o.ID); errors.Is(err, state.ErrConflict) {
		return api.Errorf(api.CodeConflict, "owner %q already has a library", o.Name)
	} else if err != nil {
		return err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return store.DeleteOwnerLibrary(ctx, o.ID) })
	fail := func(err error) error {
		undo.run(ctx)
		return err
	}
	step := func(what string, argv ...string) error {
		if err := h.run(ctx, argv...); err != nil {
			return h.applyFailed(what, err)
		}
		return nil
	}

	if err := h.FS.Mkdir(BaseWWW, libraryBase, 0o711, 0, 0); err != nil {
		return fail(h.applyFailed("creating "+BaseWWW+"/"+libraryBase, err))
	}
	if err := h.FS.Mkdir(BaseWWW, dir, 0o755, uid, uid); err != nil {
		return fail(h.applyFailed("creating "+BaseWWW+"/"+dir, err))
	}
	undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseWWW, dir) })
	id := strconv.Itoa(project)
	if err := step("assigning XFS project", xfsQuota, "-x", "-c", "project -s -p "+BaseWWW+"/"+dir+" "+id, BaseWWW); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		return h.run(ctx, xfsQuota, "-x", "-c", "project -C -p "+BaseWWW+"/"+dir+" "+id, BaseWWW)
	})
	if err := step("setting disk limit", xfsQuota, "-x", "-c", fmt.Sprintf("limit -p bhard=%dm %s", limits.DiskMB, id), BaseWWW); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		return h.run(ctx, xfsQuota, "-x", "-c", "limit -p bhard=0 "+id, BaseWWW)
	})
	if err := step("labeling the library", restorecon, "-RF", BaseWWW+"/"+dir); err != nil {
		return fail(err)
	}
	undo.add(func(context.Context) error { return unmountLibraryFromJail(h, account) })
	if err := syncOwnerJail(ctx, store, h, o.ID); err != nil {
		return fail(err)
	}
	return nil
}

// disableOwnerLibrary turns the Library setting off on every vhost that reads the library,
// takes it out of the owner's jail, archives it as vhost delete does a vhost's files, releases
// its XFS project and removes it. A rerun finishes an interrupted disable.
func disableOwnerLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) error {
	o, account, _, err := accountOwner(ctx, store, actor, "", ownerID)
	if err != nil {
		return err
	}
	dir, project, err := validate.OwnerLibrary(o.ID)
	if err != nil {
		return invalidArg(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if has, err := store.HasOwnerLibrary(ctx, o.ID); err != nil {
		return err
	} else if !has {
		return api.Errorf(api.CodeNotFound, "owner %q has no library", o.Name)
	}
	readers, err := libraryReaders(ctx, store, o.ID)
	if err != nil {
		return err
	}
	if len(readers) > 0 {
		if err := applyVhostLibraries(ctx, store, h, o.ID, readers, false); err != nil {
			return err
		}
	}
	if err := unmountLibraryFromJail(h, account); err != nil {
		return err
	}
	if err := archiveProjectTree(ctx, h, dir, libraryBase+"-"+account, project); err != nil {
		return err
	}
	return store.DeleteOwnerLibrary(ctx, o.ID)
}

// unmountLibraryFromJail detaches lib/ from the account's jail, if it is mounted there.
func unmountLibraryFromJail(h *Host, account string) error {
	mounted, err := jailMounts(h, account)
	if err != nil || !mounted[jailLibrary] {
		return err
	}
	return unmountJailEntry(h, account, jailLibrary)
}

// reconcileOwnerLibrary restores the library folder's owner and mode and, unless the owner is
// frozen at its disk limit, its XFS hard limit.
func reconcileOwnerLibrary(ctx context.Context, store *state.Store, h *Host, ownerID int64) error {
	dir, project, err := validate.OwnerLibrary(ownerID)
	if err != nil {
		return err
	}
	_, uid, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return err
	}
	if err := h.FS.Mkdir(BaseWWW, libraryBase, 0o711, 0, 0); err != nil {
		return err
	}
	if err := h.FS.Mkdir(BaseWWW, dir, 0o755, uid, uid); err != nil {
		return err
	}
	if err := h.FS.EnsureBase(BaseLibView, 0o755); err != nil {
		return err
	}
	q, err := store.GetQuotaState(ctx, ownerID)
	if err != nil || q.Enforced {
		return err
	}
	limits, err := store.GetLimits(ctx, ownerID)
	if err != nil {
		return err
	}
	return h.run(ctx, xfsQuota, "-x", "-c", fmt.Sprintf("limit -p bhard=%dm %d", limits.DiskMB, project), BaseWWW)
}
