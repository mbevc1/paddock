package ops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

// setOwnerDisabled disables or enables an owner. Disabling records the flag first, so the
// agent refuses the owner's calls at once, then locks the owner's SFTP accounts, ends their
// SSH sessions and drops their phpMyAdmin sign-ons. Enabling unlocks the accounts before it
// clears the flag, so a failure leaves the owner disabled.
func setOwnerDisabled(ctx context.Context, store *state.Store, h *Host, ownerID int64, disabled bool) error {
	if err := checkOwnerID(ownerID); err != nil {
		return err
	}
	if _, err := store.GetOwner(ctx, ownerID); errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "owner %d not found", ownerID)
	} else if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if disabled {
		if err := sshdRefusesLocked(ctx, h); err != nil {
			return err
		}
		if err := store.SetOwnerDisabled(ctx, ownerID, true); err != nil {
			return err
		}
	}
	if err := lockOwnerAccess(ctx, store, h, ownerID, disabled); err != nil {
		return err
	}
	if !disabled {
		return store.SetOwnerDisabled(ctx, ownerID, false)
	}
	return nil
}

const sshd = "/usr/sbin/sshd"

// sshdRefusesLocked checks that sshd's effective config denies lockedGroup. Host configs reach
// /etc only when bootstrap.sh runs, so an upgraded host may still lack the rule.
func sshdRefusesLocked(ctx context.Context, h *Host) error {
	res, err := h.Run.Run(ctx, []string{sshd, "-T"}, system.Opts{})
	if err != nil {
		return h.applyFailed("reading sshd's effective config", err)
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "denygroups" && slices.Contains(f[1:], lockedGroup) {
			return nil
		}
	}
	return api.Errorf(api.CodeApplyFailed, "sshd does not deny group %s, so SFTP logins would continue; rerun bootstrap.sh to install /etc/ssh/sshd_config.d/50-paddock.conf", lockedGroup)
}

// lockOwnerAccess moves the SFTP accounts of the owner's vhosts into or out of the group sshd
// refuses; locking also ends their logins and drops the vhosts' phpMyAdmin sign-ons. It tries
// every vhost before reporting a failure. The caller holds h.mu.
func lockOwnerAccess(ctx context.Context, store *state.Store, h *Host, ownerID int64, locked bool) error {
	vhosts, err := store.ListVhosts(ctx, ownerID)
	if err != nil {
		return err
	}
	var failed error
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended || sv.IsRedirect() {
			continue
		}
		failed = errors.Join(failed, lockVhostAccess(ctx, store, h, sv, locked))
	}
	return errors.Join(failed, lockOwnerAccount(ctx, store, h, ownerID, locked))
}

// lockOwnerAccount does for the owner's own SFTP account what lockVhostAccess does for a vhost's.
func lockOwnerAccount(ctx context.Context, store *state.Store, h *Host, ownerID int64, locked bool) error {
	if _, err := store.GetOwnerAccount(ctx, ownerID); errors.Is(err, state.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	name, uid, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return err
	}
	if err := h.run(ctx, usermod, "-G", accessGroups(locked), name); err != nil {
		return h.applyFailed("setting the lock of "+name, err)
	}
	if locked {
		return endSessionsOf(ctx, h, uid, name)
	}
	return nil
}

func lockVhostAccess(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, locked bool) error {
	if locked {
		users, err := store.ListPMAUsers(ctx, sv.N, time.Time{})
		if err != nil {
			return err
		}
		if err := dropPMAUsers(ctx, store, h, users); err != nil {
			return h.applyFailed("dropping the phpMyAdmin sign-ons of "+sv.ID, err)
		}
	}
	if _, err := store.AccessAccountOf(ctx, sv.N); errors.Is(err, state.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	if err := h.run(ctx, usermod, "-G", accessGroups(locked), sv.ID); err != nil {
		what := "unlocking"
		if locked {
			what = "locking"
		}
		return h.applyFailed(what+" the SFTP account of "+sv.ID, err)
	}
	if locked {
		return endSSHSessions(ctx, h, sv)
	}
	return nil
}
