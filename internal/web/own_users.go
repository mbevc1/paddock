package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/validate"
	"github.com/mbevc1/paddock/internal/web/store"
)

const usersPath = "/team"

// OwnUsersData is what the primary user's Users page shows.
type OwnUsersData struct {
	Users []store.User
	// Collaborators counts the users besides the primary one; Limit is the most allowed.
	Collaborators, Limit int
	Invites              map[int64]time.Time
	Now                  time.Time
	LastLogins           map[int64]store.LoginRecord
	NewInvite            *InviteLink
	Vhosts               []ops.VhostView
	// GrantsRead is false when the collaborators' sites could not be read, so the page offers
	// no form it cannot fill in.
	Grants     siteGrants
	GrantsRead bool
}

func (s *Server) ownUsersRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/team", Perm: PermUsers, Handler: s.ownUsersPage})
	rt.Handle(Route{Method: "POST", Pattern: "/team", Perm: PermUsers, StepUp: true, Handler: s.ownInvite})
	rt.Handle(Route{Method: "POST", Pattern: "/team/{uid}/invite", Perm: PermUsers, StepUp: true, Handler: s.ownRenewInvite})
	rt.Handle(Route{Method: "POST", Pattern: "/team/{uid}/disable", Perm: PermUsers, StepUp: true, Handler: s.ownDisable})
	rt.Handle(Route{Method: "POST", Pattern: "/team/{uid}/enable", Perm: PermUsers, StepUp: true, Handler: s.ownEnable})
	rt.Handle(Route{Method: "POST", Pattern: "/team/{uid}/remove", Perm: PermUsers, StepUp: true, Handler: s.ownRemove})
	rt.Handle(Route{Method: "POST", Pattern: "/team/{uid}/sites", Perm: PermUsers, StepUp: true, Handler: s.ownSites})
}

// ownUsersData reads the caller's owner's users; on failure it has answered the request.
func (s *Server) ownUsersData(w http.ResponseWriter, r *http.Request) (OwnUsersData, bool) {
	ctx := r.Context()
	oid := identityFrom(r).User.OwnerID
	d := OwnUsersData{Now: s.now()}
	var owner ops.OwnerView
	if err := s.agentCall(r, "owner.get", ops.OwnerIDArgs{OwnerID: oid}, &owner); err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return d, false
	}
	d.Limit = owner.Limits.MaxCollaborators
	var err error
	if d.Users, err = s.store.ListUsers(ctx, oid); err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	for _, u := range d.Users {
		if !u.Primary {
			d.Collaborators++
		}
	}
	if d.Invites, err = s.store.Invitations(ctx, oid); err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	if d.LastLogins, err = s.store.LastLogins(ctx); err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &d.Vhosts); err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return d, false
	}
	var grants []ops.UserGrants
	if err := s.agentCall(r, "owner.users.grants", struct{}{}, &grants); err != nil {
		s.log.Error("reading collaborator grants failed", "owner", oid, "err", err)
	} else {
		d.Grants, d.GrantsRead = newSiteGrants(grants), true
	}
	return d, true
}

func (s *Server) ownUsersPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.ownUsersData(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "own_users.html", Page{Title: "Team", Data: d})
}

// ownInvite adds a collaborator to the caller's owner with an invitation link. Owners only
// invite: the collaborator chooses their password through the link.
func (s *Server) ownInvite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := identityFrom(r)
	oid := id.User.OwnerID
	username := strings.TrimSpace(r.PostFormValue("username"))
	if err := validate.Username(username); err != nil {
		redirectError(w, r, usersPath, err.Error())
		return
	}
	if _, err := s.store.GetUserByName(ctx, username); err == nil {
		redirectError(w, r, usersPath, "That username is taken.")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	if err := s.agentCall(r, "owner.users.invite", ops.OwnInviteArgs{Username: username, By: id.User.Username}, nil); err != nil {
		s.agentFailed(w, r, usersPath, err)
		return
	}
	throwaway, err := auth.RandomPassword()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hash, err := s.passwords.Hash(throwaway)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	u, err := s.store.CreateUser(ctx, username, store.RoleOwner, oid, hash)
	if errors.Is(err, store.ErrConflict) {
		redirectError(w, r, usersPath, "That username is taken.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.store.ListUsers(ctx, oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mfa := true
	for _, other := range users {
		mfa = mfa && (other.ID == u.ID || other.TOTPRequired)
	}
	if mfa {
		if err := s.store.SetTOTPRequired(ctx, u.ID, true); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	link, err := s.issueInvite(r, u, "Invitation for "+username)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("collaborator invited by the primary user", "user", id.User.Username, "owner", oid, "collaborator", username)
	s.renderOwnUsers(w, r, link, "Invited "+username+". They reach no sites until you choose some below.")
}

// renderOwnUsers syncs the owner's users to the agent and shows the page with a new link.
func (s *Server) renderOwnUsers(w http.ResponseWriter, r *http.Request, link *InviteLink, flash string) {
	var syncErr string
	if err := s.syncOwnerUsers(r.Context(), identityFrom(r).User.OwnerID); err != nil {
		s.log.Error("syncing owner users to the agent failed", "err", err)
		syncErr = "The agent could not be told yet, so the change may lag until the panel restarts."
	}
	d, ok := s.ownUsersData(w, r)
	if !ok {
		return
	}
	d.NewInvite = link
	s.render(w, r, http.StatusOK, "own_users.html", Page{Title: "Team", Data: d, Flash: flash, Error: syncErr})
}

// ownCollaborator reads one of the caller's owner's users other than the primary one from the
// path; on failure it has answered the request.
func (s *Server) ownCollaborator(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil || uid <= 0 {
		http.NotFound(w, r)
		return store.User{}, false
	}
	u, err := s.store.GetUser(r.Context(), uid)
	if err != nil || u.Role != store.RoleOwner || u.OwnerID != identityFrom(r).User.OwnerID || u.Primary {
		http.NotFound(w, r)
		return store.User{}, false
	}
	return u, true
}

// ownChange asks the agent to allow op on collaborator u; on failure it has answered.
func (s *Server) ownChange(w http.ResponseWriter, r *http.Request, op string, u store.User) bool {
	args := ops.OwnUserArgs{UserID: u.ID, Username: u.Username, By: identityFrom(r).User.Username}
	if err := s.agentCall(r, op, args, nil); err != nil {
		s.agentFailed(w, r, usersPath, err)
		return false
	}
	return true
}

func (s *Server) ownRenewInvite(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownCollaborator(w, r)
	if !ok {
		return
	}
	invites, err := s.store.Invitations(r.Context(), u.OwnerID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, pending := invites[u.ID]; !pending {
		redirectError(w, r, usersPath, u.Username+" has already chosen a password.")
		return
	}
	if !s.ownChange(w, r, "owner.users.renew", u) {
		return
	}
	link, err := s.issueInvite(r, u, "New invitation link")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderOwnUsers(w, r, link, "")
}

func (s *Server) ownDisable(w http.ResponseWriter, r *http.Request) { s.ownSetDisabled(w, r, true) }

func (s *Server) ownEnable(w http.ResponseWriter, r *http.Request) { s.ownSetDisabled(w, r, false) }

// ownSetDisabled disables or enables a collaborator, ending a disabled one's sessions.
func (s *Server) ownSetDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	ctx := r.Context()
	u, ok := s.ownCollaborator(w, r)
	if !ok {
		return
	}
	if u.UserDisabled == disabled {
		redirectFlash(w, r, usersPath, "Nothing to change for "+u.Username+".")
		return
	}
	op, done := "owner.users.enable", "Enabled "+u.Username+"."
	if disabled {
		op, done = "owner.users.disable", "Disabled "+u.Username+"; their sessions were ended."
	}
	if !s.ownChange(w, r, op, u) {
		return
	}
	if err := s.store.SetUserDisabled(ctx, u.ID, disabled); err != nil {
		s.serverError(w, r, err)
		return
	}
	if disabled {
		if err := s.store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.syncedTo(w, r, u.OwnerID, usersPath, done)
}

// ownSites sets the sites a collaborator reaches to the ones ticked.
func (s *Server) ownSites(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownCollaborator(w, r)
	if !ok {
		return
	}
	ids, ok := tickedSites(w, r)
	if !ok {
		return
	}
	args := ops.OwnUserSitesArgs{OwnUserArgs: ops.OwnUserArgs{UserID: u.ID, Username: u.Username, By: identityFrom(r).User.Username}, VhostIDs: ids}
	if err := s.agentCall(r, "owner.users.sites", args, nil); err != nil {
		s.agentFailed(w, r, usersPath, err)
		return
	}
	redirectFlash(w, r, usersPath, "Sites saved for "+u.Username+".")
}

// ownRemove deletes a collaborator with their sessions, recovery codes and invitation.
func (s *Server) ownRemove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownCollaborator(w, r)
	if !ok || !s.ownChange(w, r, "owner.users.remove", u) {
		return
	}
	if err := s.store.DeleteUser(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.syncedTo(w, r, u.OwnerID, usersPath, "Removed "+u.Username+".")
}
