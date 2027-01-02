package ops

import (
	"context"
	"errors"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// VhostMailArgs are the arguments of vhost.mail.set.
type VhostMailArgs struct {
	VhostID string `json:"vhost_id"`
	Enabled bool   `json:"enabled"`
}

// VhostDirectMailArgs are the arguments of vhost.mail.direct.set.
type VhostDirectMailArgs struct {
	VhostID string `json:"vhost_id"`
	Blocked bool   `json:"blocked"`
}

func registerMailSwitch(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.mail.set", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostMailArgs](c)
		if err != nil {
			return nil, err
		}
		// Mail is the host's to allow; the server has already held this admin to the admin gate.
		if c.Actor == nil || c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin switches a site's mail")
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: sv.ID}, store.SetVhostMail(ctx, sv.N, args.Enabled)
	}})
	r.Register(agent.Op{Name: "vhost.mail.direct.set", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostDirectMailArgs](c)
		if err != nil {
			return nil, err
		}
		if c.Actor == nil || c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin blocks a site's direct mail")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		sv, err := loadServed(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		if err := store.SetVhostDirectMailBlocked(ctx, sv.N, args.Blocked); err != nil {
			return nil, err
		}
		if err := reconcileFirewall(ctx, store, h, &ReconcileResult{}); err != nil {
			return nil, errors.Join(err, store.SetVhostDirectMailBlocked(ctx, sv.N, sv.DirectMailBlocked))
		}
		return VhostResult{VhostID: sv.ID}, nil
	}})
}
