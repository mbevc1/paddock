package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// VhostMailArgs are the arguments of vhost.mail.set.
type VhostMailArgs struct {
	VhostID string `json:"vhost_id"`
	Enabled bool   `json:"enabled"`
}

func registerMailSwitch(r *agent.Registry, store *state.Store) {
	r.Register(agent.Op{Name: "vhost.mail.set", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostMailArgs](c)
		if err != nil {
			return nil, err
		}
		// Sending mail is the host's to allow, not the owner's: only an admin acting as no
		// owner, whom the server has already held to the admin gate, switches it.
		if c.Actor == nil || c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin switches a site's mail")
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: sv.ID}, store.SetVhostMail(ctx, sv.N, args.Enabled)
	}})
}
