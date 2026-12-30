package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// OwnInviteArgs are the arguments of owner.users.invite: the new collaborator's username, and
// By, the primary user's, for the notice to the owner's users.
type OwnInviteArgs struct {
	Username string `json:"username"`
	By       string `json:"by"`
}

// OwnUserArgs name one of the calling primary user's collaborators; By is the caller's username.
type OwnUserArgs struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	By       string `json:"by"`
}

// registerOwnerUsers adds the operations with which an owner's primary user manages the
// owner's collaborators. The users live in the panel's web.db, which the panel changes after
// the agent allows the change; the agent checks the caller, records the change in the audit
// log, and tells the owner's users.
func registerOwnerUsers(r *agent.Registry, store *state.Store) {
	r.Register(agent.Op{Name: "owner.users.invite", Class: agent.ClassOwner, Collab: agent.CollabNo, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnInviteArgs](c)
		if err != nil {
			return nil, err
		}
		ownerID, err := primaryCaller(ctx, store, c.Actor, args.By)
		if err != nil {
			return nil, err
		}
		if err := validate.Username(args.Username); err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "%v", err)
		}
		if err := collaboratorRoom(ctx, store, ownerID); err != nil {
			return nil, err
		}
		return nil, tellOwnerUsers(ctx, store, ownerID, args.By+" invited "+args.Username)
	}})
	for name, verb := range map[string]string{
		"owner.users.renew":   "made a new invitation link for",
		"owner.users.disable": "disabled",
		"owner.users.enable":  "enabled",
		"owner.users.remove":  "removed",
	} {
		r.Register(agent.Op{Name: name, Class: agent.ClassOwner, Collab: agent.CollabNo, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[OwnUserArgs](c)
			if err != nil {
				return nil, err
			}
			ownerID, err := primaryCaller(ctx, store, c.Actor, args.By)
			if err != nil {
				return nil, err
			}
			if err := ownCollaborator(ctx, store, ownerID, args); err != nil {
				return nil, err
			}
			return nil, tellOwnerUsers(ctx, store, ownerID, args.By+" "+verb+" "+args.Username)
		}})
	}
}

// primaryCaller returns the owner whose enabled primary user is calling, in person: an admin
// acting as the owner manages its users on the owner page instead.
func primaryCaller(ctx context.Context, store *state.Store, a *api.Actor, by string) (int64, error) {
	refused := api.Errorf(api.CodeForbidden, "only the owner's primary user manages its users")
	if a == nil || a.Role != api.RoleOwner || a.ImpersonatedBy != 0 {
		return 0, refused
	}
	acc, err := store.OwnerUserAccess(ctx, a.OwnerID, a.UserID)
	if err != nil {
		return 0, err
	}
	if !acc.Known || !acc.Primary || acc.Disabled {
		return 0, refused
	}
	if err := validate.Username(by); err != nil {
		return 0, api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	return a.OwnerID, nil
}

// ownCollaborator checks that args name one of the owner's users other than its primary one.
func ownCollaborator(ctx context.Context, store *state.Store, ownerID int64, args OwnUserArgs) error {
	if err := validate.Username(args.Username); err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	acc, err := store.OwnerUserAccess(ctx, ownerID, args.UserID)
	if err != nil {
		return err
	}
	if !acc.Known || acc.Primary {
		return api.Errorf(api.CodeNotFound, "user %d is not one of the owner's collaborators", args.UserID)
	}
	return nil
}

func tellOwnerUsers(ctx context.Context, store *state.Store, ownerID int64, msg string) error {
	_, err := store.AppendEvent(ctx, state.Event{Kind: state.EventOwnerUsers, OwnerID: ownerID, Message: msg})
	return err
}
