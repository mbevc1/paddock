package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
	"github.com/mbevc1/paddock/internal/web/store"
)

// Version is the running panel's version, shown on the status page.
var Version = "dev"

// Build describes the running panel's binary; its zero value shows nothing.
var Build api.Build

// buildTitle describes the panel's build for the hover text of the Paddock tile's version,
// or returns "" when Build was never set.
func buildTitle(b api.Build) string {
	if b.Go == "" {
		return ""
	}
	if b.Commit == "" {
		return "Built with " + b.Go + " for " + b.Platform
	}
	t := "Built from commit " + b.ShortCommit()
	if b.Modified {
		t += ", modified,"
	}
	if !b.Time.IsZero() {
		t += " of " + b.Time.UTC().Format("2006-01-02 15:04 UTC")
	}
	return t + " with " + b.Go + " for " + b.Platform
}

func (s *Server) adminRoutes(rt *Router) {
	rt.Handle(Route{Method: "POST", Pattern: "/admin/unlock", Perm: PermServer, Handler: s.adminUnlock})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/owners", Perm: PermOwners, Handler: s.ownersPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners", Perm: PermOwners, Handler: s.createOwner})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/owners/defaults", Perm: PermOwners, Handler: s.ownerDefaultsPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/defaults", Perm: PermOwners, Handler: s.setOwnerDefaults})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/owners/{id}", Perm: PermOwners, Handler: s.ownerPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/limits", Perm: PermOwners, Handler: s.setLimits})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/totp", Perm: PermOwners, StepUp: true, Handler: s.requireTOTP})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/name", Perm: PermOwners, Handler: s.renameOwner})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users", Perm: PermOwners, StepUp: true, Secret: true, Handler: s.addUser})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/disable", Perm: PermOwners, StepUp: true, Handler: s.disableUser})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/enable", Perm: PermOwners, StepUp: true, Handler: s.enableUser})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/remove", Perm: PermOwners, StepUp: true, Handler: s.removeUser})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/primary", Perm: PermOwners, StepUp: true, Handler: s.makePrimary})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/sites", Perm: PermOwners, StepUp: true, Handler: s.setUserSites})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/username", Perm: PermOwners, StepUp: true, Handler: s.renameUser})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/password", Perm: PermOwners, StepUp: true, Secret: true, Handler: s.resetUserPassword})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/users/{uid}/mfa/reset", Perm: PermOwners, StepUp: true, Handler: s.resetUserMFA})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/disable", Perm: PermOwners, Handler: s.disableOwner})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/enable", Perm: PermOwners, Handler: s.enableOwner})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/delete", Perm: PermOwners, StepUp: true, Handler: s.deleteOwner})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/owners/{id}/impersonate", Perm: PermImpersonate, Handler: s.impersonate})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/impersonate/stop", Perm: PermImpersonate, Handler: s.stopImpersonating})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/vhosts/{id}/suspend", Perm: PermOwners, Handler: s.suspendVhost})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/vhosts/{id}/resume", Perm: PermOwners, Handler: s.resumeVhost})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/php", Perm: PermPHP, Handler: s.phpPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/php", Perm: PermPHP, Handler: s.changePHP})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/php/sqlsrv", Perm: PermPHP, Handler: s.setSQLSrv})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/status", Perm: PermServer, Handler: s.statusPage})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/admins", Perm: PermServer, Handler: s.adminsPage})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/audit", Perm: PermAudit, Handler: s.auditPage})
}

// codeUse tracks whether a request already sent its TOTP code to the agent, and whether an
// admin call succeeded, which leaves the admin's window open.
type codeUse struct{ sent, unlocked bool }

type codeUseKey struct{}

// adminCall runs an admin operation. The form's TOTP code, if any, goes with the request's
// first admin call only: the agent accepts each code once, and that call opens the admin's
// 10-minute window, which covers the request's later calls.
func (s *Server) adminCall(r *http.Request, op string, args, result any) error {
	return s.callWithCode(r, op, &api.Actor{UserID: identityFrom(r).User.ID, Role: api.RoleAdmin}, args, result)
}

// callWithCode runs an operation that may need the admin gate, passing the form's code once
// per request under the login rate limits.
func (s *Server) callWithCode(r *http.Request, op string, actor *api.Actor, args, result any) error {
	id := identityFrom(r)
	code := strings.TrimSpace(r.PostFormValue("totp"))
	use, _ := r.Context().Value(codeUseKey{}).(*codeUse)
	if use != nil {
		if use.sent {
			code = ""
		} else if code != "" {
			use.sent = true
		}
	}
	keys := []string{limitAddress(r), "user:" + strings.ToLower(id.User.Username)}
	if code != "" {
		if wait := s.limiter.Wait(keys...); wait > 0 {
			return api.Errorf(api.CodeTOTPInvalid, "%s", waitMessage(wait))
		}
	}
	err := s.agent.Call(r.Context(), op, actor, code, args, result)
	if err == nil && use != nil {
		use.unlocked = true
	}
	if code != "" {
		if e := api.AsError(err); e != nil && e.Code == api.CodeTOTPInvalid {
			s.limiter.Fail(keys...)
		} else if err == nil {
			s.limiter.Succeed(keys...)
		}
	}
	return err
}

// adminRead runs an admin read; when the agent wants a fresh code it shows the unlock form.
func (s *Server) adminRead(w http.ResponseWriter, r *http.Request, op string, args, result any) bool {
	err := s.adminCall(r, op, args, result)
	if err == nil {
		return true
	}
	if e := api.AsError(err); e != nil && (e.Code == api.CodeTOTPRequired || e.Code == api.CodeTOTPInvalid) {
		s.render(w, r, http.StatusOK, "admin_unlock.html", Page{Title: "Confirm admin access", Data: r.URL.RequestURI()})
		return false
	}
	s.agentFailed(w, r, "/dashboard", err)
	return false
}

// adminUnlock checks a TOTP code with the agent, which opens the admin's window.
func (s *Server) adminUnlock(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	next := safeNext(r.PostFormValue("next"))
	err := s.agent.Call(r.Context(), "admin.totp.verify", nil, "", ops.TOTPVerifyArgs{UserID: id.User.ID, Code: strings.TrimSpace(r.PostFormValue("code"))}, nil)
	if err != nil {
		s.render(w, r, http.StatusUnauthorized, "admin_unlock.html", Page{Title: "Confirm admin access", Error: "That code did not work.", Data: next})
		return
	}
	if err := s.store.MarkSessionAuth(r.Context(), id.Session.TokenHash, s.now()); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// OwnersData is what the owners page shows; NewPassword is a created user's first password.
type OwnersData struct {
	Owners      []ops.OwnerView
	VhostCounts map[int64]int
	// MFA counts each owner's users and those with a second factor set.
	MFA map[int64]MFACount
	// LastLogin is each owner's most recent sign-in by any of their users.
	LastLogin   map[int64]OwnerLogin
	NewUser     string
	NewPassword string
	// Query is the search text as the form sends it; Any reports whether there are owners at
	// all, before the search.
	Query string
	Any   bool
	Pager Pager
	// usernames holds each owner's users' usernames, lowercased, for the search.
	usernames map[int64][]string
}

// OwnerLogin is an owner's most recent sign-in and the user who made it.
type OwnerLogin struct {
	Username string
	store.LoginRecord
}

// MFACount is how many of an owner's users have a second factor set, and how many must.
type MFACount struct{ Users, Enrolled, Required int }

// AllRequired is whether the owner's Require MFA switch is on: every user requires MFA.
func (c MFACount) AllRequired() bool { return c.Users > 0 && c.Required == c.Users }

func (s *Server) ownersPage(w http.ResponseWriter, r *http.Request) {
	var owners []ops.OwnerView
	if !s.adminRead(w, r, "owner.list", struct{}{}, &owners) {
		return
	}
	d, err := s.ownersData(r, owners)
	if err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	d.find(q.Get("q"), page)
	s.render(w, r, http.StatusOK, "owners.html", Page{Title: "Owners", Data: d})
}

// ownersData counts each owner's vhosts and the users with a second factor set.
func (s *Server) ownersData(r *http.Request, owners []ops.OwnerView) (OwnersData, error) {
	d := OwnersData{Owners: owners, VhostCounts: map[int64]int{}, MFA: map[int64]MFACount{}, LastLogin: map[int64]OwnerLogin{},
		usernames: map[int64][]string{}}
	var vhosts []ops.VhostView
	if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &vhosts); err != nil {
		return d, err
	}
	for _, v := range vhosts {
		d.VhostCounts[v.OwnerID]++
	}
	users, err := s.store.ListUsers(r.Context(), 0)
	if err != nil {
		return d, err
	}
	last, err := s.store.LastLogins(r.Context())
	if err != nil {
		return d, err
	}
	for _, u := range users {
		if u.Role != store.RoleOwner {
			continue
		}
		d.usernames[u.OwnerID] = append(d.usernames[u.OwnerID], strings.ToLower(u.Username))
		if l, ok := last[u.ID]; ok && l.Time.After(d.LastLogin[u.OwnerID].Time) {
			d.LastLogin[u.OwnerID] = OwnerLogin{Username: u.Username, LoginRecord: l}
		}
		c := d.MFA[u.OwnerID]
		c.Users++
		if u.TOTPSecret != nil {
			c.Enrolled++
		}
		if u.TOTPRequired {
			c.Required++
		}
		d.MFA[u.OwnerID] = c
	}
	return d, nil
}

// userPageSize is how many owners or admins one page of their list shows.
const userPageSize = 50

// find keeps one page of the owners whose name or users' usernames contain the search text.
func (d *OwnersData) find(query string, page int) {
	d.Any = len(d.Owners) > 0
	d.Query = strings.TrimSpace(query)
	text := strings.ToLower(d.Query)
	var matched []ops.OwnerView
	for _, o := range d.Owners {
		if strings.Contains(strings.ToLower(o.Name), text) || slices.ContainsFunc(d.usernames[o.ID], func(u string) bool { return strings.Contains(u, text) }) {
			matched = append(matched, o)
		}
	}
	d.Pager = newPager("/admin/owners", filterValues("q", d.Query), page, len(matched), userPageSize)
	d.Pager.Label, d.Pager.Noun, d.Pager.One = "Owner pages", "owners", "owner"
	start := d.Pager.Offset(userPageSize)
	d.Owners = matched[start:min(start+userPageSize, len(matched))]
}

// createOwner creates the owner in the agent and the owner's first panel user here, with a
// random password shown once.
func (s *Server) createOwner(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := strings.TrimSpace(r.PostFormValue("name"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	if err := validate.Username(username); err != nil {
		redirectError(w, r, "/admin/owners", err.Error())
		return
	}
	if _, err := s.store.GetUserByName(ctx, username); err == nil {
		redirectError(w, r, "/admin/owners", "That username is taken.")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	// A chosen password is checked before the owner exists, so a weak one creates nothing.
	password := r.PostFormValue("password")
	chosen := password != ""
	if chosen {
		if err := auth.CheckPasswordPolicy(password, username); err != nil {
			redirectError(w, r, "/admin/owners", strings.TrimPrefix(err.Error(), auth.ErrWeakPassword.Error()+": "))
			return
		}
	}
	var created ops.OwnerCreated
	if err := s.adminCall(r, "owner.create", ops.OwnerCreateArgs{Name: name}, &created); err != nil {
		s.agentFailed(w, r, "/admin/owners", err)
		return
	}
	if !chosen {
		var err error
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
	user, err := s.store.CreateUser(ctx, username, store.RoleOwner, created.OwnerID, hash)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.SetMustChangePassword(ctx, user.ID, requestReset(r)); err != nil {
		s.serverError(w, r, err)
		return
	}
	if r.PostFormValue("require_mfa") != "" {
		if err := s.store.SetTOTPRequired(ctx, user.ID, true); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if err := s.syncOwnerUsers(ctx, created.OwnerID); err != nil {
		s.log.Error("syncing owner users to the agent failed", "owner", created.OwnerID, "err", err)
	}
	var owners []ops.OwnerView
	if err := s.adminCall(r, "owner.list", struct{}{}, &owners); err != nil {
		s.agentFailed(w, r, "/admin/owners", err)
		return
	}
	// The page may hold the only copy of the new password, so missing counts must not stop it.
	d, err := s.ownersData(r, owners)
	if err != nil {
		s.log.Error("counting vhosts and MFA for the owners list failed", "err", err)
	}
	d.find("", slices.IndexFunc(owners, func(o ops.OwnerView) bool { return o.ID == created.OwnerID })/userPageSize+1)
	if chosen {
		s.render(w, r, http.StatusOK, "owners.html", Page{Title: "Owners", Flash: "Owner created. The user signs in with the password you chose.", Data: d})
		return
	}
	d.NewUser, d.NewPassword = username, password
	s.render(w, r, http.StatusOK, "owners.html", Page{Title: "Owners", Flash: "Owner created. Give the user this password; it is shown only once.", Data: d})
}

// OwnerData is what the owner page shows; Reset is a password an admin just reset.
type OwnerData struct {
	Owner       ops.OwnerView
	Users       []store.User
	Vhosts      []ops.VhostView
	PHPVersions []string
	Reset       *PasswordReset
	// SFTPSecret is the owner's SFTP account's generated password, shown once.
	SFTPSecret *OneTimePassword
	// NewUser is a user just added with a generated password, shown once.
	NewUser *OneTimePassword
	// NewInvite is an invitation link just made, shown once.
	NewInvite *InviteLink
	// Invites holds when each open invitation expires, by user ID; Now tells expired ones.
	Invites map[int64]time.Time
	Now     time.Time
	// Backups holds each vhost's backup status by vhost ID; nil when it could not be read.
	Backups map[string]ops.BackupItemView
	// Certs holds each vhost's certificate by vhost ID; nil when they could not be read.
	Certs map[string]CertPill
	// Mail holds each site's mail counts by vhost ID; nil when they could not be read.
	Mail map[string]*mailgw.SiteSummary
	// Account is the owner's SFTP account; nil when it could not be read.
	Account *OwnerAccountData
	// LastLogins holds each user's most recent sign-in, by user ID.
	LastLogins map[int64]store.LoginRecord
	// MFARequired is whether the owner's Require MFA switch is on: every user requires it.
	MFARequired bool
	// Grants holds the vhost IDs granted to each collaborator, by user ID. GrantsRead is false
	// when they could not be read, so the page offers no sites form it cannot fill in.
	Grants     map[int64]map[string]bool
	GrantsRead bool
}

// Collaborators counts the owner's users besides its primary user.
func (d OwnerData) Collaborators() int {
	n := 0
	for _, u := range d.Users {
		if !u.Primary {
			n++
		}
	}
	return n
}

// Granted reports whether a collaborator has a vhost.
func (d OwnerData) Granted(userID int64, vhostID string) bool { return d.Grants[userID][vhostID] }

// GrantCount is how many of the owner's vhosts a collaborator has.
func (d OwnerData) GrantCount(userID int64) int {
	n := 0
	for _, v := range d.Vhosts {
		if d.Grants[userID][v.ID] {
			n++
		}
	}
	return n
}

// OneTimePassword is what the one-time-password partial shows: a user's password, alone in its
// cell so that copying it picks up nothing else.
type OneTimePassword struct {
	Title, User, Password, Note string
}

// PasswordReset is a user's new password, shown once.
type PasswordReset struct {
	Username, Password string
}

// ownerData loads what the owner page shows; on failure it has answered the request.
func (s *Server) ownerData(w http.ResponseWriter, r *http.Request, oid int64) (OwnerData, bool) {
	var d OwnerData
	// The owner reads below need no code, but the owner page is admin work like the owners list.
	if !s.adminUnlocked(w, r, ownerPath(oid)) {
		return d, false
	}
	if !s.adminRead(w, r, "owner.get", ops.OwnerIDArgs{OwnerID: oid}, &d.Owner) {
		return d, false
	}
	if !s.adminRead(w, r, "vhost.list", ops.VhostListArgs{OwnerID: oid}, &d.Vhosts) {
		return d, false
	}
	if !s.adminRead(w, r, "php.version.list", struct{}{}, &d.PHPVersions) {
		return d, false
	}
	d.Backups = s.backupSummary(r, oid)
	d.Certs = s.certSummary(r, oid)
	d.Mail = s.mailCounts(r, oid)
	if a, err := s.ownerAccountData(r, oid); err != nil {
		s.log.Warn("reading the owner's SFTP account failed", "owner", oid, "err", err)
	} else {
		d.Account = &a
	}
	users, err := s.store.ListUsers(r.Context(), oid)
	if err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	d.Users = users
	d.Now = s.now()
	if d.Invites, err = s.store.Invitations(r.Context(), oid); err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	var grants []ops.UserGrants
	if err := s.adminCall(r, "owner.grants", ops.OwnerIDArgs{OwnerID: oid}, &grants); err != nil {
		s.log.Error("reading collaborator grants failed", "owner", oid, "err", err)
	} else {
		d.GrantsRead = true
		d.Grants = map[int64]map[string]bool{}
		for _, g := range grants {
			d.Grants[g.UserID] = map[string]bool{}
			for _, id := range g.VhostIDs {
				d.Grants[g.UserID][id] = true
			}
		}
	}
	d.MFARequired = len(users) > 0
	for _, u := range users {
		d.MFARequired = d.MFARequired && u.TOTPRequired
	}
	if d.LastLogins, err = s.store.LastLogins(r.Context()); err != nil {
		s.serverError(w, r, err)
		return d, false
	}
	return d, true
}

func (s *Server) ownerPage(w http.ResponseWriter, r *http.Request) {
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	d, ok := s.ownerData(w, r, oid)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d})
}

// resetUserPassword gives one of the owner's users the password the admin chose, or a random
// one shown once, and ends all of that user's sessions. Admins' passwords are reset on the server.
func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, ok := pathID(r)
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if !ok || err != nil || uid <= 0 {
		http.NotFound(w, r)
		return
	}
	u, err := s.store.GetUser(ctx, uid)
	if err != nil || u.Role != store.RoleOwner || u.OwnerID != oid {
		http.NotFound(w, r)
		return
	}
	password := r.PostFormValue("password")
	chosen := password != ""
	if chosen {
		if err := auth.CheckPasswordPolicy(password, u.Username); err != nil {
			redirectError(w, r, ownerPath(oid), strings.TrimPrefix(err.Error(), auth.ErrWeakPassword.Error()+": "))
			return
		}
	}
	d, ok := s.ownerData(w, r, oid)
	if !ok {
		return
	}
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
	audit := ops.OwnerUserPasswordArgs{OwnerUserArgs: ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, Generated: !chosen, MustChange: requestReset(r)}
	if err := s.adminCall(r, "owner.user.password.reset", audit, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if err := s.store.SetPasswordHash(ctx, u.ID, hash); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.DeleteInvitation(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.SetMustChangePassword(ctx, u.ID, requestReset(r)); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("password reset by an admin", "admin", identityFrom(r).User.Username, "user", u.Username)
	if chosen {
		s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d,
			Flash: "Password set for " + u.Username + ". Their sessions were ended."})
		return
	}
	d.Reset = &PasswordReset{Username: u.Username, Password: password}
	s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Data: d})
}

// resetUserMFA removes an owner user's authenticator and recovery codes, for a user who has
// lost both. The agent's owner.user.mfa.reset holds it to the admin gate and audits it first.
func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, ok := pathID(r)
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if !ok || err != nil || uid <= 0 {
		http.NotFound(w, r)
		return
	}
	u, err := s.store.GetUser(ctx, uid)
	if err != nil || u.Role != store.RoleOwner || u.OwnerID != oid {
		http.NotFound(w, r)
		return
	}
	if u.TOTPSecret == nil {
		redirectError(w, r, ownerPath(oid), u.Username+" has no MFA to reset.")
		return
	}
	args := ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}
	if err := s.adminCall(r, "owner.user.mfa.reset", args, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if err := s.store.SetTOTPSecret(ctx, u.ID, nil); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, u.ID, nil); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		s.serverError(w, r, err)
		return
	}
	msg := "MFA of " + u.Username + " reset and their sessions ended."
	if u.TOTPRequired {
		msg += " They set up a new authenticator at their next sign-in."
	}
	redirectFlash(w, r, ownerPath(oid), msg)
}

func (s *Server) renameOwner(w http.ResponseWriter, r *http.Request) {
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err := s.adminCall(r, "owner.update", ops.OwnerUpdateArgs{OwnerID: oid, Name: name}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	redirectFlash(w, r, ownerPath(oid), "Owner renamed to "+name+".")
}

// renameUser changes an owner user's sign-in name and tells them. Their password, second
// factor and sessions stay, since everything else refers to the user by ID.
func (s *Server) renameUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, ok := pathID(r)
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if !ok || err != nil || uid <= 0 {
		http.NotFound(w, r)
		return
	}
	u, err := s.store.GetUser(ctx, uid)
	if err != nil || u.Role != store.RoleOwner || u.OwnerID != oid {
		http.NotFound(w, r)
		return
	}
	if !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	if err := validate.Username(username); err != nil {
		redirectError(w, r, ownerPath(oid), err.Error())
		return
	}
	if username == u.Username {
		redirectFlash(w, r, ownerPath(oid), "The username is unchanged.")
		return
	}
	if _, err := s.store.GetUserByName(ctx, username); err == nil {
		redirectError(w, r, ownerPath(oid), "That username is taken.")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	rename := ops.OwnerUserRenameArgs{OwnerUserArgs: ops.OwnerUserArgs{OwnerID: oid, UserID: u.ID, Username: u.Username}, NewUsername: username}
	if err := s.adminCall(r, "owner.user.rename", rename, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if err := s.store.SetUsername(ctx, u.ID, username); errors.Is(err, store.ErrConflict) {
		redirectError(w, r, ownerPath(oid), "That username is taken.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("username changed by an admin", "admin", identityFrom(r).User.Username, "from", u.Username, "to", username)
	note := "An admin changed your username from " + u.Username + " to " + username + ". Sign in with " + username + " from now on."
	flash := "Renamed " + u.Username + " to " + username + "; they were notified."
	if u.TOTPSecret != nil {
		// The app keeps the account name from enrollment; codes depend only on the secret.
		note += " Your authenticator app still lists " + u.Username + " and its codes still work; rename that entry, or set up MFA again on the Security page."
		flash += " Their authenticator app keeps listing " + u.Username + " until they rename the entry or set it up again; its codes still work."
	}
	s.notifyUser(ctx, u.ID, "username", note)
	redirectFlash(w, r, ownerPath(oid), flash)
}

// requestReset reports whether the admin asked the user to choose a new password at the next
// sign-in.
func requestReset(r *http.Request) bool { return r.PostFormValue("request_reset") != "" }

func ownerPath(oid int64) string { return "/admin/owners/" + strconv.FormatInt(oid, 10) }

// formLimits reads the limit fields an admin filled in; empty fields keep their value.
func formLimits(r *http.Request) (ops.LimitsArgs, error) {
	var l ops.LimitsArgs
	ints := map[string]**int{
		"max_vhosts": &l.MaxVhosts, "disk_mb": &l.DiskMB, "max_databases": &l.MaxDatabases, "max_db_users": &l.MaxDBUsers,
		"max_access_accounts": &l.MaxAccessAccounts, "memory_max_mb": &l.MemoryMaxMB, "cpu_quota_pct": &l.CPUQuotaPct,
		"tasks_max": &l.TasksMax, "pm_max_children": &l.PMMaxChildren, "max_user_connections": &l.MaxUserConnections,
		"max_cron_jobs": &l.MaxCronJobs, "max_mail_per_hour": &l.MaxMailPerHour, "max_mail_per_day": &l.MaxMailPerDay,
		"max_collaborators": &l.MaxCollaborators,
	}
	for field, dst := range ints {
		v := strings.TrimSpace(r.PostFormValue(field))
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return l, errors.New(field + " must be a number")
		}
		*dst = &n
	}
	php := r.PostForm["php_versions"]
	l.PHPVersions = &php
	return l, nil
}

func (s *Server) setLimits(w http.ResponseWriter, r *http.Request) {
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	limits, err := formLimits(r)
	if err != nil {
		redirectError(w, r, ownerPath(oid), err.Error())
		return
	}
	if err := s.adminCall(r, "owner.limits.set", ops.OwnerLimitsArgs{OwnerID: oid, Limits: limits}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	redirectFlash(w, r, ownerPath(oid), "Limits saved and applied to the owner's vhosts.")
}

// LimitsInputs are the limit fields of a form: the values to show and the PHP versions to offer.
type LimitsInputs struct {
	Limits      ops.LimitsView
	PHPVersions []string
}

// OwnerDefaultsData is the default limits page.
type OwnerDefaultsData struct {
	Limits      ops.LimitsView
	PHPVersions []string
}

const ownerDefaultsPath = "/admin/owners/defaults"

func (s *Server) ownerDefaultsPage(w http.ResponseWriter, r *http.Request) {
	var d OwnerDefaultsData
	if !s.adminRead(w, r, "owner.defaults.get", struct{}{}, &d.Limits) ||
		!s.adminRead(w, r, "php.version.list", struct{}{}, &d.PHPVersions) {
		return
	}
	s.render(w, r, http.StatusOK, "owner_defaults.html", Page{Title: "Default limits", Data: d})
}

func (s *Server) setOwnerDefaults(w http.ResponseWriter, r *http.Request) {
	limits, err := formLimits(r)
	if err != nil {
		redirectError(w, r, ownerDefaultsPath, err.Error())
		return
	}
	if err := s.adminCall(r, "owner.defaults.set", limits, nil); err != nil {
		s.agentFailed(w, r, ownerDefaultsPath, err)
		return
	}
	redirectFlash(w, r, ownerDefaultsPath, "Default limits saved. Owners created from now on get them.")
}

// requireTOTP makes a second factor mandatory, or optional, for the owner's users.
func (s *Server) requireTOTP(w http.ResponseWriter, r *http.Request) {
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	required := r.PostFormValue("required") == "on"
	users, err := s.store.ListUsers(r.Context(), oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.adminCall(r, "owner.mfa.require", ops.OwnerMFARequireArgs{OwnerID: oid, Required: required}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	for _, u := range users {
		if err := s.store.SetTOTPRequired(r.Context(), u.ID, required); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	redirectFlash(w, r, ownerPath(oid), "MFA requirement saved.")
}

func (s *Server) disableOwner(w http.ResponseWriter, r *http.Request) {
	s.setOwnerDisabled(w, r, true)
}

func (s *Server) enableOwner(w http.ResponseWriter, r *http.Request) {
	s.setOwnerDisabled(w, r, false)
}

// setOwnerDisabled asks the agent first, since it locks the SFTP accounts and refuses a
// disabled owner's calls, then disables or enables the owner's users here and ends their
// sessions.
func (s *Server) setOwnerDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	ctx := r.Context()
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	op, done := "owner.enable", "Owner enabled: their users can sign in and their SFTP accounts work again."
	if disabled {
		op, done = "owner.disable", "Owner disabled: their users are signed out and their SFTP accounts are locked. Their vhosts keep serving."
	}
	back := formNext(r, ownerPath(oid))
	if err := s.adminCall(r, op, ops.OwnerIDArgs{OwnerID: oid}, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	users, err := s.store.ListUsers(ctx, oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, u := range users {
		if err := s.store.SetDisabled(ctx, u.ID, disabled); err != nil {
			s.serverError(w, r, err)
			return
		}
		if disabled {
			if err := s.store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
	}
	redirectFlash(w, r, back, done)
}

func (s *Server) deleteOwner(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.adminCall(r, "owner.delete", ops.OwnerIDArgs{OwnerID: oid}, nil); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	users, err := s.store.ListUsers(ctx, oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, u := range users {
		if err := s.store.DeleteUser(ctx, u.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	redirectFlash(w, r, "/admin/owners", "Owner deleted.")
}

// impersonate starts acting as an owner. The session token is rotated, the owner's users are
// told, and every agent call from now on names both identities.
func (s *Server) impersonate(w http.ResponseWriter, r *http.Request) {
	oid, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	id := identityFrom(r)
	if !s.adminUnlocked(w, r, ownerPath(oid)) {
		return
	}
	var owner ops.OwnerView
	if err := s.adminCall(r, "owner.get", ops.OwnerIDArgs{OwnerID: oid}, &owner); err != nil {
		s.agentFailed(w, r, ownerPath(oid), err)
		return
	}
	if owner.Disabled {
		redirectError(w, r, ownerPath(oid), owner.Name+" is disabled; enable the owner to act as them.")
		return
	}
	if err := s.rotateSession(w, r, oid); err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.store.ListUsers(r.Context(), oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, u := range users {
		s.notifyUser(r.Context(), u.ID, "impersonation", "Admin "+id.User.Username+" started acting on your account.")
	}
	dest := "/dashboard"
	if next := r.PostFormValue("next"); next != "" {
		dest = next
	}
	redirectFlash(w, r, dest, "You are acting as "+owner.Name+".")
}

func (s *Server) stopImpersonating(w http.ResponseWriter, r *http.Request) {
	if err := s.rotateSession(w, r, 0); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirectFlash(w, r, "/admin/owners", "You are acting as yourself again.")
}

// rotateSession replaces the session with a fresh token on a privilege change, keeping the
// step-up time.
func (s *Server) rotateSession(w http.ResponseWriter, r *http.Request, impersonating int64) error {
	id := identityFrom(r)
	next, err := s.startSession(w, r, id.User, true, impersonating)
	if err != nil {
		return err
	}
	return s.store.MarkSessionAuth(r.Context(), next.Session.TokenHash, id.Session.AuthAt)
}

// PHPPageData is the installed PHP versions and how many vhosts use each.
type PHPPageData struct {
	Installed []string
	Vhosts    map[string]int
	// SQLSrv is PHP's SQL Server support; nil when it could not be read.
	SQLSrv *ops.SQLSrvView
}

func (s *Server) phpPage(w http.ResponseWriter, r *http.Request) {
	d := PHPPageData{Vhosts: map[string]int{}}
	if !s.adminRead(w, r, "php.version.list", struct{}{}, &d.Installed) {
		return
	}
	var vhosts []ops.VhostView
	if !s.adminRead(w, r, "vhost.list", ops.VhostListArgs{}, &vhosts) {
		return
	}
	for _, v := range vhosts {
		d.Vhosts[v.PHPVersion]++
	}
	var sqlsrv ops.SQLSrvView
	if err := s.adminCall(r, "php.sqlsrv.get", struct{}{}, &sqlsrv); err != nil {
		s.log.Error("reading SQL Server support failed", "err", err)
	} else {
		d.SQLSrv = &sqlsrv
	}
	s.render(w, r, http.StatusOK, "php.html", Page{Title: "PHP versions", Data: d})
}

func (s *Server) suspendVhost(w http.ResponseWriter, r *http.Request) {
	s.adminJob(w, r, "vhost.suspend", ops.VhostIDArgs{VhostID: r.PathValue("id")}, formNext(r, "/dashboard"))
}

func (s *Server) resumeVhost(w http.ResponseWriter, r *http.Request) {
	s.adminJob(w, r, "vhost.resume", ops.VhostIDArgs{VhostID: r.PathValue("id")}, formNext(r, "/dashboard"))
}

// adminWindowClosed reports an admin call refused for want of a current TOTP code.
func adminWindowClosed(err error) bool {
	e := api.AsError(err)
	return e != nil && (e.Code == api.CodeTOTPRequired || e.Code == api.CodeTOTPInvalid)
}

// adminUnlocked shows the unlock form, which returns to the request's page, when the admin
// window is closed; it reports whether the request may go on.
func (s *Server) adminUnlocked(w http.ResponseWriter, r *http.Request, back string) bool {
	locked, err := s.adminLocked(r)
	switch {
	case err != nil:
		s.agentFailed(w, r, "/dashboard", err)
		return false
	case locked:
		s.render(w, r, http.StatusOK, "admin_unlock.html", Page{Title: "Confirm admin access", Data: back})
		return false
	}
	return true
}

// adminLocked reports whether admin actions need a TOTP code before they run.
func (s *Server) adminLocked(r *http.Request) (bool, error) {
	err := s.adminCall(r, "owner.list", struct{}{}, &[]ops.OwnerView{})
	if adminWindowClosed(err) {
		return true, nil
	}
	return false, err
}

// adminJob starts a long admin operation and shows its progress page, which returns to back.
func (s *Server) adminJob(w http.ResponseWriter, r *http.Request, op string, args any, back string) {
	var job api.JobResult
	if err := s.adminCall(r, op, args, &job); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	http.Redirect(w, r, "/jobs/"+job.JobID+"?next="+url.QueryEscape(back), http.StatusSeeOther)
}

// setSQLSrv turns PHP's SQL Server support on, with Microsoft's driver license accepted, or off.
func (s *Server) setSQLSrv(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("enabled") == "on"
	if on && r.PostFormValue("accept_eula") == "" {
		redirectError(w, r, "/admin/php", "Accept Microsoft's ODBC driver license to turn SQL Server support on.")
		return
	}
	s.adminJob(w, r, "php.sqlsrv.set", ops.SQLSrvArgs{Enabled: on, AcceptEULA: on}, "/admin/php")
}

func (s *Server) changePHP(w http.ResponseWriter, r *http.Request) {
	op := "php.version.install"
	if r.PostFormValue("action") == "remove" {
		op = "php.version.remove"
	}
	s.adminJob(w, r, op, ops.PHPVersionArgs{Version: r.PostFormValue("version")}, "/admin/php")
}

// StatusData is what the server status page shows.
type StatusData struct {
	Version string
	// BuildTitle is the hover text of the version.
	BuildTitle string
	// AgentDown says the agent could not be reached, so nothing else is set.
	AgentDown   bool
	PHPVersions []string
	// DBServer is empty when the agent could not read it.
	DBServer ops.DBServerView
	// DBUpgradeNeeded says MariaDB's system tables are older than the server.
	DBUpgradeNeeded bool
	// HealthOK is false when the agent could not report Health.
	HealthOK bool
	Health   []HealthRow
	Problems int
	// Show is the table's filter: "" for every vhost, statusProblems for those with a problem,
	// statusCerts for those whose certificate needs attention. Problems counts them all.
	Show string
	// Query and Owner are the search and owner filter as the form sends them; Owners are the
	// owner filter's choices.
	Query, Owner string
	Owners       []VhostOwner
	Pager        Pager
}

// The status table's filters, as its problems parameter takes them.
const (
	statusProblems = "1"
	statusCerts    = "certs"
)

// HealthRow is one vhost on the status page, with its certificate and services summarized.
// Problem marks any problem; CertProblem marks a certificate that needs attention.
type HealthRow struct {
	ops.VhostHealth
	// Mail is the site's mail in the last 24 hours, nil when it has none or none was read.
	Mail        *mailgw.SiteSummary
	OwnerName   string
	CertLabel   string
	CertClass   string
	Problem     bool
	CertProblem bool
}

// certPill summarizes a certificate as a badge label and class, and whether it needs attention.
func certPill(c ops.CertStatus, now time.Time) (label, class string, problem bool) {
	switch {
	case c.Error != "":
		label, class, problem = "error", "failed", true
	case c.NotAfter == nil && c.Staged:
		label = "issued, activating"
	case c.NotAfter == nil:
		label = "pending"
	case !c.NotAfter.After(now):
		label, class, problem = "expired "+c.NotAfter.UTC().Format(time.DateOnly), "failed", true
	case c.NotAfter.Sub(now) < ops.CertWarnWindow:
		label, class, problem = "expires "+c.NotAfter.UTC().Format(time.DateOnly), "warn", true
	default:
		label, class = "valid until "+c.NotAfter.UTC().Format(time.DateOnly), "active"
	}
	if c.Source == state.CertUpload && c.Error == "" {
		label = "uploaded, " + label
	}
	return label, class, problem
}

// CertPill is a certificate in the vhost lists: a short label, its badge class, and the full
// label or the error as the title.
type CertPill struct {
	Label, Class, Title string
}

func listCertPill(c ops.CertStatus, now time.Time) CertPill {
	title, class, _ := certPill(c, now)
	p := CertPill{Class: class, Title: title}
	switch {
	case c.Error != "":
		p.Label, p.Title = "error", c.Error
	case c.NotAfter == nil && c.Staged:
		p.Label = "activating"
	case c.NotAfter == nil:
		p.Label = "pending"
	case class == "failed":
		p.Label = "expired"
	case class == "warn":
		p.Label = "expires soon"
	default:
		p.Label = "valid"
	}
	return p
}

// certSummary returns the certificates of the vhosts the caller sees, of one owner when an
// admin names one, by vhost ID; nil when they cannot be read, which the lists show as a dash.
func (s *Server) certSummary(r *http.Request, owner int64) map[string]CertPill {
	var certs []ops.VhostCert
	if err := s.agentCall(r, "cert.summary", ops.VhostListArgs{OwnerID: owner}, &certs); err != nil {
		s.log.Warn("reading certificate status failed", "owner", owner, "err", err)
		return nil
	}
	now := s.now()
	out := make(map[string]CertPill, len(certs))
	for _, c := range certs {
		out[c.VhostID] = listCertPill(c.Cert, now)
	}
	return out
}

// healthProblems counts what the status page flags: vhosts with a stopped or unknown unit or a
// certificate that needs attention, plus an outdated MariaDB; certs counts the certificates
// alone.
func healthProblems(health []ops.VhostHealth, dbUpgrade bool, now time.Time) (problems, certs int) {
	for _, v := range health {
		row := healthRow(v, nil, now)
		if row.Problem {
			problems++
		}
		if row.CertProblem {
			certs++
		}
	}
	if dbUpgrade {
		problems++
	}
	return problems, certs
}

func healthRow(v ops.VhostHealth, owners map[int64]string, now time.Time) HealthRow {
	row := HealthRow{VhostHealth: v, OwnerName: owners[v.OwnerID]}
	row.CertLabel, row.CertClass, row.CertProblem = certPill(v.Cert, now)
	row.Problem = row.CertProblem
	for _, u := range []ops.UnitState{v.Backend, v.FPM} {
		if u == ops.UnitInactive || u == ops.UnitUnknown {
			row.Problem = true
		}
	}
	return row
}

// AdminRow is one admin on the admins page; Last is nil before their first sign-in.
type AdminRow struct {
	User store.User
	Last *store.LoginRecord
}

// AdminsData is what the admins page shows; Me is the viewer's user ID.
type AdminsData struct {
	Admins []AdminRow
	Me     int64
	// Query is the search text as the form sends it; Any reports whether there are admins at
	// all, before the search.
	Query string
	Any   bool
	Pager Pager
}

// adminsPage lists the admins from web.db. Root manages them with paddock admin on the server,
// so the page has no actions.
func (s *Server) adminsPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	last, err := s.store.LastLogins(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	d := AdminsData{Me: identityFrom(r).User.ID, Query: strings.TrimSpace(q.Get("q"))}
	text := strings.ToLower(d.Query)
	var matched []AdminRow
	for _, u := range users {
		if u.Role != store.RoleAdmin {
			continue
		}
		d.Any = true
		if !strings.Contains(strings.ToLower(u.Username), text) {
			continue
		}
		row := AdminRow{User: u}
		if l, ok := last[u.ID]; ok {
			row.Last = &l
		}
		matched = append(matched, row)
	}
	page, _ := strconv.Atoi(q.Get("page"))
	d.Pager = newPager("/admin/admins", filterValues("q", d.Query), page, len(matched), userPageSize)
	d.Pager.Label, d.Pager.Noun, d.Pager.One = "Admin pages", "admins", "admin"
	start := d.Pager.Offset(userPageSize)
	d.Admins = matched[start:min(start+userPageSize, len(matched))]
	s.render(w, r, http.StatusOK, "admins.html", Page{Title: "Admins", Data: d})
}

func (s *Server) statusPage(w http.ResponseWriter, r *http.Request) {
	d := StatusData{Version: Version, BuildTitle: buildTitle(Build)}
	err := s.adminCall(r, "php.version.list", struct{}{}, &d.PHPVersions)
	if agentDown(err) {
		s.log.Error("the agent is not answering", "err", err)
		d.AgentDown = true
		s.render(w, r, http.StatusOK, "status.html", Page{Title: "Server status", Data: d})
		return
	}
	if err := s.adminCall(r, "db.server.version", struct{}{}, &d.DBServer); err != nil {
		s.log.Warn("reading the MariaDB version failed", "err", err)
	}
	var check ops.DBServerCheck
	if err := s.adminCall(r, "db.server.check", struct{}{}, &check); err != nil {
		s.log.Warn("checking MariaDB's system tables failed", "err", err)
	}
	d.DBUpgradeNeeded = check.UpgradeNeeded
	var owners []ops.OwnerView
	if !s.adminRead(w, r, "owner.list", struct{}{}, &owners) {
		return
	}
	var health []ops.VhostHealth
	if err := s.adminCall(r, "server.health", struct{}{}, &health); err != nil {
		s.log.Warn("reading server health failed", "err", err)
	} else {
		names := make(map[int64]string, len(owners))
		for _, o := range owners {
			names[o.ID] = o.Name
		}
		d.HealthOK = true
		if show := r.URL.Query().Get("problems"); show == statusProblems || show == statusCerts {
			d.Show = show
		}
		d.Query = strings.TrimSpace(r.URL.Query().Get("q"))
		query := newTextQuery(d.Query)
		seen := map[int64]bool{}
		for _, v := range health {
			seen[v.OwnerID] = true
		}
		d.Owners, d.Owner = ownerChoices(seen, names, r.URL.Query().Get("owner"))
		mail := map[string]mailgw.SiteSummary{}
		var sum ops.MailSummaryView
		if err := s.agentCall(r, "mail.summary", struct{}{}, &sum); err != nil {
			s.log.Warn("reading the mail gateway's state failed", "err", err)
		}
		for _, m := range sum.Sites {
			mail[m.Site] = m
		}
		for _, v := range health {
			row := healthRow(v, names, s.now())
			if m, ok := mail[v.ID]; ok {
				row.Mail = &m
			}
			if row.Problem {
				d.Problems++
			}
			if d.Show == statusProblems && !row.Problem || d.Show == statusCerts && !row.CertProblem ||
				d.Owner != "" && strconv.FormatInt(row.OwnerID, 10) != d.Owner || !query.matches(row.Primary, row.ID, row.OwnerName) {
				continue
			}
			d.Health = append(d.Health, row)
		}
	}
	if d.DBUpgradeNeeded {
		d.Problems++
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	d.Pager = newPager("/admin/status", filterValues("problems", d.Show, "q", d.Query, "owner", d.Owner), page, len(d.Health), vhostPageSize)
	d.Pager.Label, d.Pager.Noun, d.Pager.One = "Vhost pages", "vhosts", "vhost"
	start := d.Pager.Offset(vhostPageSize)
	d.Health = d.Health[start:min(start+vhostPageSize, len(d.Health))]
	s.render(w, r, http.StatusOK, "status.html", Page{Title: "Server status", Data: d})
}

// List is the owner's vhosts as the vhosts list shows them, without the owner column.
func (d OwnerData) List() VhostList {
	return VhostList{Vhosts: d.Vhosts, Backups: d.Backups, Certs: d.Certs, Mail: d.Mail, Admin: true,
		DisabledOwners: map[int64]bool{d.Owner.ID: d.Owner.Disabled}, Next: ownerPath(d.Owner.ID), Empty: "No vhosts yet."}
}
