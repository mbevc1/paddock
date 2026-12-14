package ops

import (
	"context"
	"errors"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// BaseLibView is the empty mount point of the library view; the sandbox of a vhost that reads
// the library puts a tmpfs over it.
const BaseLibView = render.LibraryView

// VhostLibraryArgs are the arguments of vhost.library.set.
type VhostLibraryArgs struct {
	VhostID string `json:"vhost_id"`
	Enabled bool   `json:"enabled"`
}

// VhostLibraryView is a vhost's Library setting: whether its owner has a library, whether the
// vhost reads it, and the path its PHP includes it by.
type VhostLibraryView struct {
	Available bool   `json:"available"`
	Enabled   bool   `json:"enabled"`
	Path      string `json:"path,omitempty"`
}

func registerVhostLibrary(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.library.set", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostLibraryArgs](c)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: args.VhostID}, setVhostLibrary(ctx, store, h, c.Actor, args)
	}})
}

// setVhostLibrary turns the vhost's Library setting on or off and applies it to the vhost's FPM
// pool and cron jobs through a reconcile of the owner, which restarts the units whose sandbox
// changed. A failure puts the setting back and reconciles again.
func setVhostLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostLibraryArgs) error {
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Library == args.Enabled {
		return nil
	}
	if args.Enabled {
		if has, err := store.HasOwnerLibrary(ctx, sv.OwnerID); err != nil {
			return err
		} else if !has {
			return api.Errorf(api.CodeConflict, "create the library on the SFTP page first")
		}
	}
	return applyVhostLibraries(ctx, store, h, sv.OwnerID, []state.Vhost{sv}, args.Enabled)
}

// applyVhostLibraries records the setting for the vhosts and reconciles their owner. The caller
// holds h.mu.
func applyVhostLibraries(ctx context.Context, store *state.Store, h *Host, ownerID int64, vhosts []state.Vhost, on bool) error {
	if on {
		if err := h.FS.EnsureBase(BaseLibView, 0o755); err != nil {
			return h.applyFailed("creating "+BaseLibView, err)
		}
	}
	set := func(on bool) error {
		for _, sv := range vhosts {
			if err := store.SetVhostLibrary(ctx, sv.N, on); err != nil {
				return err
			}
		}
		return nil
	}
	if err := set(on); err != nil {
		return err
	}
	res, err := reconcileOwner(ctx, store, h, ownerID)
	if err == nil && len(res.Errors) == 0 {
		return nil
	}
	if err == nil {
		err = api.Errorf(api.CodeApplyFailed, "applying the Library setting left %s: %s", problems(len(res.Errors)), strings.Join(res.Errors, "; "))
	}
	if serr := set(!on); serr != nil {
		return errors.Join(err, serr)
	}
	if _, rerr := reconcileOwner(ctx, store, h, ownerID); rerr != nil {
		h.logger().Error("restoring the Library setting failed", "owner", ownerID, "err", rerr)
	}
	return err
}

// libraryReaders returns the owner's vhosts that read the library.
func libraryReaders(ctx context.Context, store *state.Store, ownerID int64) ([]state.Vhost, error) {
	vhosts, err := store.ListVhosts(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	var out []state.Vhost
	for _, sv := range vhosts {
		if sv.Library {
			out = append(out, sv)
		}
	}
	return out, nil
}

func vhostLibraryView(ctx context.Context, store *state.Store, sv state.Vhost) (VhostLibraryView, error) {
	has, err := store.HasOwnerLibrary(ctx, sv.OwnerID)
	if err != nil || !has {
		return VhostLibraryView{Enabled: sv.Library}, err
	}
	account, _, err := validate.OwnerAccount(sv.OwnerID)
	if err != nil {
		return VhostLibraryView{}, err
	}
	return VhostLibraryView{Available: true, Enabled: sv.Library, Path: BaseLibView + "/" + account}, nil
}
