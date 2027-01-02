package ops

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

// VhostStorageArgs turns a redirect vhost's private file space on or off.
type VhostStorageArgs struct {
	VhostID string `json:"vhost_id"`
	On      bool   `json:"on"`
}

func registerVhostStorage(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.storage.set", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostStorageArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setVhostStorage(ctx, store, h, c.Actor, args)
	}})
}

func setVhostStorage(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostStorageArgs) error {
	sv, err := loadVhost(ctx, store, actor, args.VhostID)
	if err != nil {
		return err
	}
	if !sv.IsRedirect() {
		return api.Errorf(api.CodeConflict, "vhost %s is no redirect and always has its files", sv.ID)
	}
	sv, err = lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	if sv.Storage == args.On {
		return nil
	}
	if !args.On {
		if h.dumping[sv.ID] {
			return api.Errorf(api.CodeConflict, "an import or export of %s is running", sv.ID)
		}
		v, err := renderedVhost(ctx, store, sv)
		if err != nil {
			return err
		}
		if err := teardownStorage(ctx, store, h, sv, v); err != nil {
			return err
		}
		return store.SetVhostStorage(ctx, sv.N, false)
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return err
	}
	sv.Storage = true
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	l, err := render.NewLimits(sv.OwnerID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	if err := applyStorage(ctx, h, undo, sv, v, l, limits.DiskMB); err != nil {
		undo.run(context.WithoutCancel(ctx))
		return err
	}
	if err := store.SetVhostStorage(ctx, sv.N, true); err != nil {
		undo.run(context.WithoutCancel(ctx))
		return err
	}
	// The space stands without its owner jail mount; the next sync or reconcile adds it.
	if err := syncOwnerJail(ctx, store, h, sv.OwnerID); err != nil {
		h.logger().Error("mounting a private space in its owner's jail failed", "vhost", sv.ID, "err", err)
	}
	return nil
}

// applyStorage builds the private file space of a redirect or app vhost: the parts of a site that hold and
// reach its files (user, private/ folder, XFS project, SFTP jail and its mount) and none that
// serve or run code. Each step registers its undo.
func applyStorage(ctx context.Context, h *Host, undo *rollback, sv state.Vhost, v render.Vhost, l render.Limits, diskMB int) error {
	id, uid := sv.ID, strconv.Itoa(sv.UID)
	step := func(what string, argv ...string) error {
		if err := h.run(ctx, argv...); err != nil {
			return h.applyFailed(what, err)
		}
		return nil
	}

	if err := step("creating group "+id, groupadd, "-g", uid, id); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, groupdel, id); err != nil && exitCode(err) != groupdelNoSuchGrp {
			return err
		}
		return nil
	})
	if err := step("creating user "+id, useradd, "-u", uid, "-g", uid, "-M", "-d", BaseWWW+"/"+id,
		"-s", "/sbin/nologin", "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0", id); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, userdel, id); err != nil {
			return err
		}
		return h.FS.RemoveTree(BaseMailSpool, id)
	})

	if err := h.FS.Mkdir(BaseWWW, id, siteDirMode, 0, sv.UID); err != nil {
		return h.applyFailed("creating "+BaseWWW+"/"+id, err)
	}
	undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseWWW, id) })
	for _, d := range storageSubdirs {
		if err := h.FS.Mkdir(BaseWWW, id+"/"+d.name, d.mode, sv.UID, sv.UID); err != nil {
			return h.applyFailed("creating "+d.name, err)
		}
	}

	project := strconv.Itoa(sv.N)
	if err := step("assigning XFS project", xfsQuota, "-x", "-c", "project -s -p "+BaseWWW+"/"+id+" "+project, BaseWWW); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		return h.run(ctx, xfsQuota, "-x", "-c", "project -C -p "+BaseWWW+"/"+id+" "+project, BaseWWW)
	})
	if err := step("setting disk limit", xfsQuota, "-x", "-c", fmt.Sprintf("limit -p bhard=%dm %s", diskMB, project), BaseWWW); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error {
		return h.run(ctx, xfsQuota, "-x", "-c", "limit -p bhard=0 "+project, BaseWWW)
	})
	if err := step("labeling "+id, restorecon, "-RF", BaseWWW+"/"+id); err != nil {
		return err
	}

	files, err := storageFiles(v, l)
	if err != nil {
		return err
	}
	for _, f := range files {
		change, err := h.Files.Write(f)
		if err != nil {
			return h.applyFailed("writing "+f.Path, err)
		}
		undo.add(func(context.Context) error { return change.Restore() })
	}

	if err := h.FS.Mkdir(BaseJail, id, 0o755, 0, 0); err != nil {
		return h.applyFailed("creating the jail", err)
	}
	undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseJail, id) })
	if err := h.FS.EnsureDir(BaseJail, id+"/"+v.Primary(), 0o755, 0, 0); err != nil {
		return h.applyFailed("creating the jail", err)
	}

	userUnit := "user@" + uid + ".service"
	if err := step("masking "+userUnit, systemctl, "mask", userUnit); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "unmask", userUnit) })
	if err := step("reloading systemd", systemctl, "daemon-reload"); err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "daemon-reload") })
	unit := v.JailMountUnit()
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "disable", "--now", unit) })
	return step("starting "+unit, systemctl, "enable", "--now", unit)
}

// storageFiles are the rendered files of a private file space: its owner's slice, its login
// slice and its jail mount, and for an app its program's unit and environment.
func storageFiles(v render.Vhost, l render.Limits) ([]render.File, error) {
	owner, err := render.OwnerSlice(l)
	if err != nil {
		return nil, err
	}
	user, err := render.UserSliceDropIn(v, l)
	if err != nil {
		return nil, err
	}
	mount, err := render.JailMount(v)
	if err != nil {
		return nil, err
	}
	files := []render.File{owner, user, mount}
	if v.IsApp() {
		unit, env, err := render.AppFiles(v)
		if err != nil {
			return nil, err
		}
		files = append(files, unit, env)
	}
	return files, nil
}

// teardownStorage removes the private file space of a redirect or app vhost: its SFTP account, owner jail
// mount, jail, user and files, which are archived as a deleted site's are. Every step accepts
// work already done, so a failed run can be repeated.
func teardownStorage(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, v render.Vhost) error {
	id, uid := sv.ID, strconv.Itoa(sv.UID)
	if acct, err := store.AccessAccountOf(ctx, sv.N); err == nil {
		if err := teardownAccess(ctx, store, h, sv, acct); err != nil {
			return err
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		return err
	}
	if err := unmountVhostFromOwnerJail(ctx, store, h, sv); err != nil {
		return err
	}
	if err := h.stopUnit(ctx, v.JailMountUnit()); err != nil {
		return err
	}
	for _, f := range []string{
		fmt.Sprintf("/etc/systemd/system/user-%d.slice.d/limits.conf", v.UID()),
		"/etc/systemd/system/" + v.JailMountUnit(),
	} {
		if _, err := h.Files.Remove(f); err != nil {
			return h.applyFailed("removing "+f, err)
		}
	}
	if err := h.run(ctx, systemctl, "unmask", "user@"+uid+".service"); err != nil {
		return h.applyFailed("unmasking user@"+uid+".service", err)
	}
	if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
		return h.applyFailed("reloading systemd", err)
	}
	if err := h.FS.RemoveTree(BaseJail, id); err != nil {
		return h.applyFailed("removing the jail", err)
	}
	if err := archiveTree(ctx, h, sv); err != nil {
		return err
	}
	if err := h.run(ctx, userdel, id); err != nil && exitCode(err) != userdelNoSuchUser {
		return h.applyFailed("removing user "+id, err)
	}
	if err := h.FS.RemoveTree(BaseMailSpool, id); err != nil {
		return h.applyFailed("removing the mail spool of "+id, err)
	}
	if err := h.run(ctx, groupdel, id); err != nil && exitCode(err) != groupdelNoSuchGrp {
		return h.applyFailed("removing group "+id, err)
	}
	if err := h.FS.PruneOlder(BaseArchive, h.now().Add(-ArchiveRetention)); err != nil {
		h.logger().Error("pruning old archives failed", "err", err)
	}
	return nil
}
