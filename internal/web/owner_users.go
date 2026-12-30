package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/validate"
	"github.com/mbevc1/paddock/internal/web/store"
)

// addUser gives an owner another user with the owner's rights. The user copies the owner's MFA
// requirement and, under a disabled owner, starts disabled with the owner.
func (s *Server) addUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	if err := validate.Username(username); err != nil {
		redirectError(w, r, ownerPath(oid), err.Error())
		return
	}
	password := r.PostFormValue("password")
	chosen := password != ""
	invited := r.PostFormValue("invite") != ""
	if invited && chosen {
		redirectError(w, r, ownerPath(oid), "Leave the password empty to invite: the user chooses it through the link.")
		return
	}
	if chosen {
		if err := auth.CheckPasswordPolicy(password, username); err != nil {
			redirectError(w, r, ownerPath(oid), strings.TrimPrefix(err.Error(), auth.ErrWeakPassword.Error()+": "))
			return
		}
	}
	d, ok := s.ownerData(w, r, oid)
	if !ok {
		return
	}
	if _, err := s.store.GetUserByName(ctx, username); err == nil {
		redirectError(w, r, ownerPath(oid), "That username is taken.")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	var err error
	if !chosen {
		if password, err = auth.RandomPassword(); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	hash, err := s.passwords.Hash(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mustChange := requestReset(r) && !invited
	audit := ops.OwnerUserCreateArgs{OwnerID: oid, Username: username, Generated: !chosen && !invited, MustChange: mustChange, Invited: invited}
	if err := s.adminCall(r, "owner.user.create", audit, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	u, err := s.store.CreateUser(ctx, username, store.RoleOwner, oid, hash)
	if errors.Is(err, store.ErrConflict) {
		redirectError(w, r, ownerPath(oid), "That username is taken.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, set := range []struct {
		on bool
		fn func() error
	}{
		{d.MFARequired, func() error { return s.store.SetTOTPRequired(ctx, u.ID, true) }},
		{mustChange, func() error { return s.store.SetMustChangePassword(ctx, u.ID, true) }},
		{d.Owner.Disabled, func() error { return s.store.SetDisabled(ctx, u.ID, true) }},
	} {
		if set.on {
			if err := set.fn(); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
	}
	s.log.Info("owner user added by an admin", "admin", identityFrom(r).User.Username, "owner", oid, "user", username)
	flash := "Added " + username + "."
	if chosen {
		s.synced(w, r, oid, flash)
		return
	}
	var syncErr string
	if err := s.syncOwnerUsers(ctx, oid); err != nil {
		s.log.Error("syncing owner users to the agent failed", "owner", oid, "err", err)
		syncErr = "The agent could not be told yet, so collaborator access may lag until the panel restarts."
	}
	if u, err = s.store.GetUser(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Users = append(d.Users, u)
	if invited {
		if d.NewInvite, err = s.issueInvite(r, u, "Invitation for "+username); err != nil {
			s.serverError(w, r, err)
			return
		}
		d.Invites[u.ID] = d.NewInvite.Expires
		s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d, Flash: flash, Error: syncErr})
		return
	}
	note := "Shown only once."
	if mustChange {
		note += " They choose their own password at their first sign-in."
	}
	d.NewUser = &OneTimePassword{Title: "New user", User: username, Password: password, Note: note}
	s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d, Flash: flash, Error: syncErr})
}

// ownerUser reads the owner and one of the owner's users from the path; on failure it has
// answered the request.
func (s *Server) ownerUser(w http.ResponseWriter, r *http.Request) (int64, store.User, bool) {
	oid, ok := pathID(r)
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if !ok || err != nil || uid <= 0 {
		http.NotFound(w, r)
		return 0, store.User{}, false
	}
	u, err := s.store.GetUser(r.Context(), uid)
	if err != nil || u.Role != store.RoleOwner || u.OwnerID != oid {
		http.NotFound(w, r)
		return 0, store.User{}, false
	}
	return oid, u, true
}

func (s *Server) disableUser(w http.ResponseWriter, r *http.Request) { s.setUserDisabled(w, r, true) }

func (s *Server) enableUser(w http.ResponseWriter, r *http.Request) { s.setUserDisabled(w, r, false) }

// setUserDisabled disables or enables one of an owner's users apart from the owner, and ends a
// disabled user's sessions.
func (s *Server) setUserDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	ctx := r.Context()
	oid, u, ok := s.ownerUser(w, r)
	if !ok || !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	op, done := "owner.user.enable", "Enabled "+u.Username+"."
	if disabled {
		op, done = "owner.user.disable", "Disabled "+u.Username+"; their sessions were ended."
	}
	if u.UserDisabled == disabled {
		redirectFlash(w, r, ownerPath(oid), "Nothing to change for "+u.Username+".")
		return
	}
	if err := s.adminCall(r, op, ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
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
	} else if u2, err := s.store.GetUser(ctx, u.ID); err == nil && u2.Disabled {
		done = "Enabled " + u.Username + "; they still cannot sign in while the owner is disabled."
	}
	s.synced(w, r, oid, done)
}

// removeUser deletes one of an owner's users with their sessions and recovery codes. The
// primary user, and so the last one, goes only with the owner.
func (s *Server) removeUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, u, ok := s.ownerUser(w, r)
	if !ok || !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	if u.Primary {
		redirectError(w, r, ownerPath(oid), u.Username+" is the owner's primary user; make another user primary first, or delete the owner.")
		return
	}
	users, err := s.store.ListUsers(ctx, oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(users) < 2 {
		redirectError(w, r, ownerPath(oid), u.Username+" is the owner's only user; delete the owner instead.")
		return
	}
	if err := s.adminCall(r, "owner.user.remove", ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if err := s.store.DeleteUser(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("owner user removed by an admin", "admin", identityFrom(r).User.Username, "owner", oid, "user", u.Username)
	s.synced(w, r, oid, "Removed "+u.Username+".")
}

// makePrimary hands the owner's primary role to another of the owner's users.
func (s *Server) makePrimary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, u, ok := s.ownerUser(w, r)
	if !ok || !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	if u.Primary {
		redirectFlash(w, r, ownerPath(oid), u.Username+" is already the primary user.")
		return
	}
	if err := s.adminCall(r, "owner.user.primary", ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if err := s.store.SetPrimary(ctx, oid, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("primary user changed by an admin", "admin", identityFrom(r).User.Username, "owner", oid, "user", u.Username)
	s.synced(w, r, oid, u.Username+" is now the primary user.")
}

// ownerUsersSync is the agent's copy of one owner's users as web.db holds them; ok is false
// for an owner with no primary user, which has no users left.
func ownerUsersSync(oid int64, users []store.User) (ops.OwnerUsersSync, bool) {
	o := ops.OwnerUsersSync{OwnerID: oid, Users: []ops.OwnerUserState{}}
	for _, u := range users {
		if u.Role != store.RoleOwner || u.OwnerID != oid {
			continue
		}
		o.Users = append(o.Users, ops.OwnerUserState{ID: u.ID, Disabled: u.UserDisabled})
		if u.Primary {
			o.Primary = u.ID
		}
	}
	return o, o.Primary != 0
}

// syncOwnerUsers sends the agent one owner's users, which tell it who is a collaborator. On
// failure the agent keeps its last copy until the next one, at the panel's next start.
func (s *Server) syncOwnerUsers(ctx context.Context, oid int64) error {
	users, err := s.store.ListUsers(ctx, oid)
	if err != nil {
		return err
	}
	o, ok := ownerUsersSync(oid, users)
	if !ok {
		return nil
	}
	return s.agent.Call(ctx, "owner.users.sync", nil, "", ops.OwnerUsersSyncArgs{Owners: []ops.OwnerUsersSync{o}}, nil)
}

// synced finishes a change to an owner's users: it syncs them to the agent and redirects with
// done, or with what failed, since the change itself is saved either way.
func (s *Server) synced(w http.ResponseWriter, r *http.Request, oid int64, done string) {
	s.syncedTo(w, r, oid, ownerPath(oid), done)
}

// syncedTo is synced, redirecting to back.
func (s *Server) syncedTo(w http.ResponseWriter, r *http.Request, oid int64, back, done string) {
	if err := s.syncOwnerUsers(r.Context(), oid); err != nil {
		s.log.Error("syncing owner users to the agent failed", "owner", oid, "err", err)
		redirectError(w, r, back, done+" The agent could not be told yet, so collaborator access may lag until the panel restarts.")
		return
	}
	redirectFlash(w, r, back, done)
}

// SyncAllOwnerUsers sends the agent every owner's users, retrying every interval until it
// succeeds or ctx ends.
func (s *Server) SyncAllOwnerUsers(ctx context.Context, interval time.Duration) {
	for {
		err := s.syncAll(ctx)
		if err == nil {
			return
		}
		s.log.Error("syncing owner users to the agent failed", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (s *Server) syncAll(ctx context.Context) error {
	users, err := s.store.ListUsers(ctx, 0)
	if err != nil {
		return err
	}
	byOwner := map[int64][]store.User{}
	for _, u := range users {
		if u.Role == store.RoleOwner {
			byOwner[u.OwnerID] = append(byOwner[u.OwnerID], u)
		}
	}
	args := ops.OwnerUsersSyncArgs{Owners: []ops.OwnerUsersSync{}}
	for oid, us := range byOwner {
		if o, ok := ownerUsersSync(oid, us); ok {
			args.Owners = append(args.Owners, o)
		}
	}
	slices.SortFunc(args.Owners, func(a, b ops.OwnerUsersSync) int { return cmp.Compare(a.OwnerID, b.OwnerID) })
	return s.agent.Call(ctx, "owner.users.sync", nil, "", args, nil)
}

// siteGrants holds the vhost IDs granted to each collaborator, by user ID.
type siteGrants map[int64]map[string]bool

func newSiteGrants(grants []ops.UserGrants) siteGrants {
	g := siteGrants{}
	for _, u := range grants {
		g[u.UserID] = map[string]bool{}
		for _, id := range u.VhostIDs {
			g[u.UserID][id] = true
		}
	}
	return g
}

// UserSites is the form that sets which of an owner's vhosts a collaborator reaches.
type UserSites struct {
	Action, CSRF string
	UserID       int64
	Vhosts       []ops.VhostView
	Granted      map[string]bool
}

func userSites(p Page, action string, userID int64, vhosts []ops.VhostView, grants siteGrants) UserSites {
	return UserSites{Action: action, CSRF: p.CSRF(), UserID: userID, Vhosts: vhosts, Granted: grants[userID]}
}

// Count is how many of the owner's vhosts the collaborator reaches.
func (u UserSites) Count() int {
	n := 0
	for _, v := range u.Vhosts {
		if u.Granted[v.ID] {
			n++
		}
	}
	return n
}

// tickedSites reads the vhost IDs ticked in a UserSites form; on failure it has answered.
func tickedSites(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return nil, false
	}
	if ids := r.PostForm["vhost"]; ids != nil {
		return ids, true
	}
	return []string{}, true
}

// setUserSites grants a collaborator the owner's vhosts ticked on the owner page.
func (s *Server) setUserSites(w http.ResponseWriter, r *http.Request) {
	oid, u, ok := s.ownerUser(w, r)
	if !ok || !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	if u.Primary {
		redirectError(w, r, ownerPath(oid), u.Username+" is the primary user, who has every site.")
		return
	}
	ids, ok := tickedSites(w, r)
	if !ok {
		return
	}
	args := ops.OwnerUserGrantsArgs{OwnerUserArgs: ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, VhostIDs: ids}
	if err := s.adminCall(r, "owner.user.grants.set", args, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	redirectFlash(w, r, ownerPath(oid), "Sites saved for "+u.Username+".")
}
