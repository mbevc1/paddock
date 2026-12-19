package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/web/store"
)

// inviteTTL is how long an invitation link works.
const inviteTTL = 72 * time.Hour

// InviteLink is an invitation link, shown once to the admin who made it.
type InviteLink struct {
	Title, User, Link string
	Expires           time.Time
}

// InvitePage is what the invitation page shows: the invited user, or nothing for a link that
// is not valid.
type InvitePage struct {
	Username, Token string
}

func (s *Server) inviteRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/invite", Perm: PermPublic, Handler: s.invitePage})
	rt.Handle(Route{Method: "POST", Pattern: "/invite", Perm: PermPublic, Handler: s.acceptInvite})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/invite", Perm: PermOwners, StepUp: true, Handler: s.renewInvite})
}

// newInviteToken returns a random token for a link and the hash state.db keeps of it.
func newInviteToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, inviteHash(token), nil
}

func inviteHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// issueInvite gives user u a new invitation and returns its link. The token goes in the
// query, which the panel never logs.
func (s *Server) issueInvite(r *http.Request, u store.User, title string) (*InviteLink, error) {
	token, hash, err := newInviteToken()
	if err != nil {
		return nil, err
	}
	expires := s.now().Add(inviteTTL)
	if err := s.store.SetInvitation(r.Context(), u.ID, hash, expires); err != nil {
		return nil, err
	}
	return &InviteLink{Title: title, User: u.Username, Link: s.origin + "/invite?" + url.Values{"token": {token}}.Encode(), Expires: expires}, nil
}

func (s *Server) renderInvite(w http.ResponseWriter, r *http.Request, status int, p InvitePage, msg string) {
	s.render(w, r, status, "invite.html", Page{Title: "Set your password", Data: p, Error: msg})
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	u, err := s.store.InvitedUser(r.Context(), inviteHash(token))
	if errors.Is(err, store.ErrNotFound) {
		s.renderInvite(w, r, http.StatusNotFound, InvitePage{}, "")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderInvite(w, r, http.StatusOK, InvitePage{Username: u.Username, Token: token}, "")
}

// acceptInvite sets the invited user's password. A token that matches no invitation counts
// as a failed sign-in, so guessing is slowed and fail2ban sees it.
func (s *Server) acceptInvite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	keys := []string{"invite:" + limitAddress(r)}
	if wait := s.limiter.Attempt(keys...); wait > 0 {
		s.renderInvite(w, r, http.StatusTooManyRequests, InvitePage{}, waitMessage(wait))
		return
	}
	defer s.limiter.Release(keys...)
	token := r.PostFormValue("token")
	u, err := s.store.InvitedUser(ctx, inviteHash(token))
	if errors.Is(err, store.ErrNotFound) {
		s.limiter.Fail(keys...)
		s.logSignInFailed(r)
		s.renderInvite(w, r, http.StatusNotFound, InvitePage{}, "")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page := InvitePage{Username: u.Username, Token: token}
	password := r.PostFormValue("password")
	if err := auth.CheckPasswordPolicy(password, u.Username); err != nil {
		s.renderInvite(w, r, http.StatusOK, page, strings.TrimPrefix(err.Error(), auth.ErrWeakPassword.Error()+": "))
		return
	}
	if password != r.PostFormValue("confirm") {
		s.renderInvite(w, r, http.StatusOK, page, "The passwords do not match.")
		return
	}
	hash, err := s.passwords.Hash(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := s.store.AcceptInvitation(ctx, inviteHash(token), hash); errors.Is(err, store.ErrNotFound) {
		s.renderInvite(w, r, http.StatusNotFound, InvitePage{}, "")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.limiter.Succeed(keys...)
	s.log.Info("invitation accepted", "user", u.Username, "ip", clientIP(r))
	http.Redirect(w, r, withMessage("/login", "flash", "Password set. Sign in as "+u.Username+"."), http.StatusSeeOther)
}

// renewInvite gives an invited user who has not chosen a password yet a new link.
func (s *Server) renewInvite(w http.ResponseWriter, r *http.Request) {
	oid, u, ok := s.ownerUser(w, r)
	if !ok {
		return
	}
	invites, err := s.store.Invitations(r.Context(), oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, pending := invites[u.ID]; !pending {
		redirectError(w, r, ownerPath(oid), u.Username+" has already chosen a password; reset it instead.")
		return
	}
	d, ok := s.ownerData(w, r, oid)
	if !ok {
		return
	}
	if err := s.adminCall(r, "owner.user.invite", ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	link, err := s.issueInvite(r, u, "New invitation link")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.NewInvite = link
	d.Invites[u.ID] = link.Expires
	s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d})
}
