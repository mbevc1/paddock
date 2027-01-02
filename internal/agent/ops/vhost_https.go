package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// VhostHTTPSRedirectArgs are the arguments of vhost.https_redirect.set.
type VhostHTTPSRedirectArgs struct {
	VhostID string `json:"vhost_id"`
	Enabled bool   `json:"enabled"`
}

func registerVhostHTTPSRedirect(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.https_redirect.set", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostHTTPSRedirectArgs](c)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: args.VhostID}, setHTTPSRedirect(ctx, store, h, c.Actor, args)
	}})
}

// setHTTPSRedirect makes a site's front redirect plain HTTP to HTTPS, or proxy it to the site,
// and records the setting once Apache has the new config.
func setHTTPSRedirect(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostHTTPSRedirectArgs) error {
	sv, err := loadServed(ctx, store, actor, args.VhostID)
	if err != nil {
		return err
	}
	sv, err = lockUsable(ctx, store, h, sv)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.AllowHTTP == !args.Enabled {
		return nil
	}
	next := sv
	next.AllowHTTP = !args.Enabled
	v, err := renderedVhost(ctx, store, next)
	if err != nil {
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	if err := applyFront(ctx, h, undo, v, opts); err != nil {
		return err
	}
	if err := store.SetVhostAllowHTTP(ctx, sv.N, next.AllowHTTP); err != nil {
		undo.run(ctx)
		return err
	}
	return nil
}
