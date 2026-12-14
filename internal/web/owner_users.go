package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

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
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mustChange := requestReset(r)
	audit := ops.OwnerUserCreateArgs{OwnerID: oid, Username: username, Generated: !chosen, MustChange: mustChange}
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
		redirectFlash(w, r, ownerPath(oid), flash)
		return
	}
	if u, err = s.store.GetUser(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Users = append(d.Users, u)
	note := "Shown only once."
	if mustChange {
		note += " They choose their own password at their first sign-in."
	}
	d.NewUser = &OneTimePassword{Title: "New user", User: username, Password: password, Note: note}
	s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d, Flash: flash})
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
	redirectFlash(w, r, ownerPath(oid), done)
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
	redirectFlash(w, r, ownerPath(oid), "Removed "+u.Username+".")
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
	redirectFlash(w, r, ownerPath(oid), u.Username+" is now the primary user.")
}
