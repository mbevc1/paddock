package ops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// libraryBase holds the owners' libraries below BaseWWW, on the file system with project quotas.
const libraryBase = "lib"

// registerOwnerLibraries adds owner.library.create and owner.library.remove (§19.3).
func registerOwnerLibraries(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.library.create", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, createOwnerLibrary(ctx, store, h, c.Actor, args.OwnerID)
	}})
	r.Register(agent.Op{Name: "owner.library.remove", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, removeOwnerLibrary(ctx, store, h, c.Actor, args.OwnerID)
	}})
	registerLibraryTransfer(r, store, h)
}

// createOwnerLibrary makes the owner's library folder and the transfer folder beside it, owned by
// the owner account, in one XFS project limited to the owner's disk_mb, and mounts them at lib/
// and lib-transfer/ in the account's jail. Every step is undone on failure. The owner account is
// the library's only writer, so it must exist.
func createOwnerLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) error {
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
	id := strconv.Itoa(project)
	for _, f := range []struct {
		rel  string
		mode fs.FileMode
	}{{dir, 0o755}, {dir + render.LibraryTransferSuffix, 0o700}} {
		if err := h.FS.Mkdir(BaseWWW, f.rel, f.mode, uid, uid); err != nil {
			return fail(h.applyFailed("creating "+BaseWWW+"/"+f.rel, err))
		}
		undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseWWW, f.rel) })
		if err := step("assigning XFS project", xfsQuota, "-x", "-c", "project -s -p "+BaseWWW+"/"+f.rel+" "+id, BaseWWW); err != nil {
			return fail(err)
		}
		undo.add(func(ctx context.Context) error {
			return h.run(ctx, xfsQuota, "-x", "-c", "project -C -p "+BaseWWW+"/"+f.rel+" "+id, BaseWWW)
		})
	}
	if err := step("setting disk limit", xfsQuota, "-x", "-c", fmt.Sprintf("limit -p bhard=%dm %s", limits.DiskMB, id), BaseWWW); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		return h.run(ctx, xfsQuota, "-x", "-c", "limit -p bhard=0 "+id, BaseWWW)
	})
	if err := step("labeling the library", restorecon, "-RF", BaseWWW+"/"+dir, BaseWWW+"/"+dir+render.LibraryTransferSuffix); err != nil {
		return fail(err)
	}
	undo.add(func(context.Context) error { return unmountLibraryFromJail(h, account) })
	if err := syncOwnerJail(ctx, store, h, o.ID); err != nil {
		return fail(err)
	}
	return nil
}

// removeOwnerLibrary turns the Library setting off on every vhost that reads the library,
// takes it out of the owner's jail, archives it as vhost delete does a vhost's files, releases
// its XFS project and removes it with its transfer folder and the archives there. A rerun
// finishes an interrupted removal.
func removeOwnerLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) error {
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
	transfer := dir + render.LibraryTransferSuffix
	if exists, err := h.FS.Exists(BaseWWW, transfer); err != nil {
		return h.applyFailed("inspecting "+BaseWWW+"/"+transfer, err)
	} else if exists {
		if err := h.run(ctx, xfsQuota, "-x", "-c", "project -C -p "+BaseWWW+"/"+transfer+" "+strconv.Itoa(project), BaseWWW); err != nil {
			return h.applyFailed("releasing the XFS project", err)
		}
		if err := h.FS.RemoveTree(BaseWWW, transfer); err != nil {
			return h.applyFailed("removing "+BaseWWW+"/"+transfer, err)
		}
	}
	return store.DeleteOwnerLibrary(ctx, o.ID)
}

// unmountLibraryFromJail detaches lib/ and lib-transfer/ from the account's jail, where mounted.
func unmountLibraryFromJail(h *Host, account string) error {
	mounted, err := jailMounts(h, account)
	if err != nil {
		return err
	}
	var failed error
	for _, entry := range []string{jailLibrary, jailLibraryTransfer} {
		if mounted[entry] {
			failed = errors.Join(failed, unmountJailEntry(h, account, entry))
		}
	}
	return failed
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
	// Libraries made before the transfer folder existed get it here.
	transfer := dir + render.LibraryTransferSuffix
	had, err := h.FS.Exists(BaseWWW, transfer)
	if err != nil {
		return err
	}
	if err := h.FS.Mkdir(BaseWWW, transfer, 0o700, uid, uid); err != nil {
		return err
	}
	if !had {
		if err := h.run(ctx, xfsQuota, "-x", "-c", "project -s -p "+BaseWWW+"/"+transfer+" "+strconv.Itoa(project), BaseWWW); err != nil {
			return err
		}
		if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+transfer); err != nil {
			return err
		}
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
