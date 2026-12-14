package agent

import (
	"context"
	"encoding/json"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/validate"
)

// Collaborator reports whether an owner actor is a collaborator: an owner's user other than
// the primary user, as the panel last synced them. An admin acting as an owner is not one, and
// neither is anyone of an owner the panel has not synced yet.
func (s *Server) Collaborator(ctx context.Context, a *api.Actor) bool {
	if s.Store == nil || a == nil || a.Role != api.RoleOwner || a.ImpersonatedBy != 0 {
		return false
	}
	acc, err := s.Store.OwnerUserAccess(ctx, a.OwnerID, a.UserID)
	return err != nil || acc.Synced && !acc.Primary
}

// collaboratorAllowed applies op's collaborator rule to an owner's call. A user the panel did
// not report for a synced owner, or one it reported disabled, is refused outright.
func (s *Server) collaboratorAllowed(ctx context.Context, op Op, c *Call) error {
	if s.Store == nil || c.Actor.ImpersonatedBy != 0 {
		return nil
	}
	acc, err := s.Store.OwnerUserAccess(ctx, c.Actor.OwnerID, c.Actor.UserID)
	switch {
	case err != nil:
		return err
	case !acc.Synced || acc.Primary && !acc.Disabled:
		return nil
	case !acc.Known:
		return api.Errorf(api.CodeForbidden, "user %d is not one of owner %d's users", c.Actor.UserID, c.Actor.OwnerID)
	case acc.Disabled:
		return api.Errorf(api.CodeForbidden, "user %d is disabled", c.Actor.UserID)
	}
	switch op.Collab {
	case CollabAny, CollabFiltered:
		return nil
	case CollabSite:
		return s.collaboratorSite(ctx, c)
	default:
		return api.Errorf(api.CodeForbidden, "%s is for the owner's primary user", op.Name)
	}
}

// collaboratorSite refuses a collaborator's call on a vhost not granted to them, as if the
// vhost did not exist.
func (s *Server) collaboratorSite(ctx context.Context, c *Call) error {
	var args struct {
		VhostID string `json:"vhost_id"`
		Account string `json:"account"`
	}
	if len(c.Args) > 0 {
		if err := json.Unmarshal(c.Args, &args); err != nil {
			return api.Errorf(api.CodeInvalidArgument, "arguments do not match %s", c.Op)
		}
	}
	id := args.VhostID
	if id == "" {
		id = args.Account
	}
	n, err := validate.VhostID(id)
	if err != nil {
		return api.Errorf(api.CodeForbidden, "%s needs a vhost granted to you", c.Op)
	}
	ok, err := s.Store.Granted(ctx, c.Actor.UserID, n)
	if err != nil {
		return err
	}
	if !ok {
		return api.Errorf(api.CodeNotFound, "vhost %s not found", id)
	}
	return nil
}
