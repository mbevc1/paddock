package ops

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

// ownerJailMount matches the mount points of owner jails below BaseJail: o<owner>/<domain>.
var ownerJailMount = regexp.MustCompile(`^o[0-9]{5}/[^/]+$`)

// jailLibrary and jailLibraryTransfer are the jail folders holding the owner's library and the
// archives uploaded for it; a domain has at least two labels, so no vhost folder takes them.
const (
	jailLibrary         = "lib"
	jailLibraryTransfer = "lib-transfer"
)

// libraryFolders maps the jail folders of an owner's library to their folders below BaseWWW.
func libraryFolders(ownerID int64) (map[string]string, error) {
	dir, _, err := validate.OwnerLibrary(ownerID)
	if err != nil {
		return nil, err
	}
	return map[string]string{jailLibrary: dir, jailLibraryTransfer: dir + render.LibraryTransferSuffix}, nil
}

// isLibraryEntry reports whether a jail folder belongs to the library rather than a vhost.
func isLibraryEntry(name string) bool { return name == jailLibrary || name == jailLibraryTransfer }

// syncOwnerJail makes the owner's jail hold an ID-mapped mount of each active or suspended vhost
// of the owner, named after its primary domain (§19.2), and the owner's library at lib/, and
// removes the mounts and folders of what left. It tries every entry before reporting a failure.
// The caller holds h.mu.
func syncOwnerJail(ctx context.Context, store *state.Store, h *Host, ownerID int64) error {
	if _, err := store.GetOwnerAccount(ctx, ownerID); errors.Is(err, state.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	name, ownerUID, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return err
	}
	vhosts, err := store.ListVhosts(ctx, ownerID)
	if err != nil {
		return err
	}
	want := map[string]state.Vhost{}
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended || sv.IsRedirect() {
			continue
		}
		v, err := renderedVhost(ctx, store, sv)
		if err != nil {
			return err
		}
		want[v.Primary()] = sv
	}
	library, err := store.HasOwnerLibrary(ctx, ownerID)
	if err != nil {
		return err
	}
	mounted, err := jailMounts(h, name)
	if err != nil {
		return err
	}

	var failed error
	for domain := range mounted {
		if isLibraryEntry(domain) && library {
			continue
		}
		if _, ok := want[domain]; !ok {
			failed = errors.Join(failed, unmountJailEntry(h, name, domain))
		}
	}
	entries, err := h.FS.ListDirs(BaseJail, name)
	if err != nil {
		return errors.Join(failed, err)
	}
	for _, domain := range entries {
		if isLibraryEntry(domain) && library {
			continue
		}
		if _, ok := want[domain]; !ok && !mounted[domain] {
			failed = errors.Join(failed, h.FS.RemoveTree(BaseJail, name+"/"+domain))
		}
	}
	domains := make([]string, 0, len(want))
	for domain := range want {
		domains = append(domains, domain)
	}
	slices.Sort(domains)
	for _, domain := range domains {
		if mounted[domain] {
			continue
		}
		sv := want[domain]
		if err := mountJailEntry(ctx, h, name, domain, sv, ownerUID); err != nil {
			failed = errors.Join(failed, h.applyFailed(fmt.Sprintf("mounting %s in %s's jail", sv.ID, name), err))
		}
	}
	if library {
		folders, err := libraryFolders(ownerID)
		if err != nil {
			return errors.Join(failed, err)
		}
		for _, entry := range []string{jailLibrary, jailLibraryTransfer} {
			if mounted[entry] {
				continue
			}
			if err := bindJailLibrary(h, name, entry, folders[entry]); err != nil {
				failed = errors.Join(failed, h.applyFailed(fmt.Sprintf("mounting %s/ in %s's jail", entry, name), err))
			}
		}
	}
	return failed
}

// bindJailLibrary mounts a library folder at entry in the jail. The library belongs to the owner
// account already, so it needs no ID map.
func bindJailLibrary(h *Host, account, entry, dir string) error {
	if err := h.FS.Mkdir(BaseJail, account+"/"+entry, 0o755, 0, 0); err != nil {
		return err
	}
	return h.idMaps().Bind(h.FS.hostPath(path.Join(BaseWWW, dir)), h.FS.hostPath(path.Join(BaseJail, account, entry)))
}

func mountJailEntry(ctx context.Context, h *Host, account, domain string, sv state.Vhost, ownerUID int) error {
	if err := h.FS.Mkdir(BaseJail, account+"/"+domain, 0o755, 0, 0); err != nil {
		return err
	}
	live, err := ownerJailMountCount(h)
	if err != nil {
		return err
	}
	return h.idMaps().Mount(ctx, system.IDMount{
		Source:  h.FS.hostPath(path.Join(BaseWWW, sv.ID)),
		Target:  h.FS.hostPath(path.Join(BaseJail, account, domain)),
		Inside:  sv.UID,
		Outside: ownerUID,
		// Kernels before RHEL 9.6 keep one user namespace alive per ID-mapped mount.
		Limit: live + 1,
	})
}

// unmountJailEntry detaches one vhost's mount from the owner's jail and removes its folder.
func unmountJailEntry(h *Host, account, domain string) error {
	if err := h.idMaps().Unmount(h.FS.hostPath(path.Join(BaseJail, account, domain))); err != nil {
		return h.applyFailed(fmt.Sprintf("unmounting %s from %s's jail", domain, account), err)
	}
	return h.FS.RemoveTree(BaseJail, account+"/"+domain)
}

// unmountOwnerJail detaches every mount in the owner account's jail. The caller holds h.mu.
func unmountOwnerJail(h *Host, account string) error {
	mounted, err := jailMounts(h, account)
	if err != nil {
		return err
	}
	var failed error
	for domain := range mounted {
		failed = errors.Join(failed, unmountJailEntry(h, account, domain))
	}
	return failed
}

// jailMounts returns the domains mounted directly in an owner account's jail.
func jailMounts(h *Host, account string) (map[string]bool, error) {
	prefix := h.FS.hostPath(path.Join(BaseJail, account)) + "/"
	mps, err := h.FS.mountsBelow(path.Join(BaseJail, account))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, mp := range mps {
		if rest, ok := strings.CutPrefix(mp, prefix); ok && !strings.Contains(rest, "/") {
			out[rest] = true
		}
	}
	return out, nil
}

// ownerJailMountCount counts the ID-mapped mounts of all owner jails.
func ownerJailMountCount(h *Host) (int, error) {
	prefix := h.FS.hostPath(BaseJail) + "/"
	mps, err := h.FS.mountsBelow(BaseJail)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, mp := range mps {
		if rest, ok := strings.CutPrefix(mp, prefix); ok && ownerJailMount.MatchString(rest) && !isLibraryEntry(path.Base(rest)) {
			n++
		}
	}
	return n, nil
}

// unmountVhostFromOwnerJail takes a vhost about to go out of its owner's jail. The caller holds
// h.mu.
func unmountVhostFromOwnerJail(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) error {
	if _, err := store.GetOwnerAccount(ctx, sv.OwnerID); errors.Is(err, state.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	name, _, err := validate.OwnerAccount(sv.OwnerID)
	if err != nil {
		return err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	mounted, err := jailMounts(h, name)
	if err != nil {
		return err
	}
	if !mounted[v.Primary()] {
		return nil
	}
	return unmountJailEntry(h, name, v.Primary())
}

// RestoreOwnerJails closes the namespace limit and mounts the vhosts of every owner jail again
// at agent start, since mounts do not survive a reboot. A jail it cannot complete is logged and
// the others still go ahead.
func RestoreOwnerJails(ctx context.Context, store *state.Store, h *Host, log *slog.Logger) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.idMaps().Reset(); err != nil {
		log.Error("closing user.max_user_namespaces failed", "err", err)
	}
	accounts, err := store.ListOwnerAccounts(ctx, 0)
	if err != nil {
		log.Error("listing owner accounts to restore their jails failed", "err", err)
		return
	}
	for _, a := range accounts {
		if err := syncOwnerJail(ctx, store, h, a.OwnerID); err != nil {
			log.Error("restoring an owner jail failed", "owner", a.OwnerID, "err", err)
		}
	}
}
