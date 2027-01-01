package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

// Session settings (§11.3).
const (
	cookieName      = "__Host-pd_session"
	idleLife        = 30 * time.Minute
	absoluteLife    = 12 * time.Hour
	stepUpWindow    = 5 * time.Minute
	touchInterval   = time.Minute
	tokenBytes      = 32
	csrfField       = "csrf"
	csrfHeader      = "X-CSRF-Token"
	maxFormBytes    = 256 << 10
	userAgentMaxLen = 200
)

// Identity is the signed-in user behind a request.
type Identity struct {
	User    store.User
	Session store.Session
	// Pending means the password passed and the second factor has not.
	Pending bool
	// MustEnroll means an admin requires TOTP for this owner and none is enrolled yet.
	MustEnroll bool
	// MustChangePassword means an admin chose or reset the password, which the user must replace.
	MustChangePassword bool
}

// Admin reports whether the user is an admin.
func (i *Identity) Admin() bool { return i.User.Role == store.RoleAdmin }

// Impersonating returns the owner an admin acts as, or 0.
func (i *Identity) Impersonating() int64 {
	if !i.Admin() {
		return 0
	}
	return i.Session.Impersonating
}

// OwnerID returns the owner whose resources the user works on: their own, or the one an
// admin impersonates.
func (i *Identity) OwnerID() int64 {
	if i.Admin() {
		return i.Session.Impersonating
	}
	return i.User.OwnerID
}

// Can reports whether the user holds a permission.
func (i *Identity) Can(p Permission) bool {
	if i == nil || i.Pending {
		return p == PermPublic
	}
	if p == PermAccount && i.Collaborator() {
		return false
	}
	if p == PermUsers {
		return !i.Admin() && i.User.Primary
	}
	return grants[api.Role(i.User.Role)][p]
}

// Collaborator reports whether the user is one of an owner's users other than the primary one,
// who reaches only the vhosts granted to them.
func (i *Identity) Collaborator() bool { return !i.Admin() && !i.User.Primary }

// Actor is how the agent sees this user: an admin, an owner, or an admin acting as an owner.
func (i *Identity) Actor() *api.Actor {
	switch {
	case i.Impersonating() != 0:
		return &api.Actor{UserID: i.User.ID, Role: api.RoleOwner, OwnerID: i.Impersonating(), ImpersonatedBy: i.User.ID}
	case i.Admin():
		return &api.Actor{UserID: i.User.ID, Role: api.RoleAdmin}
	default:
		return &api.Actor{UserID: i.User.ID, Role: api.RoleOwner, OwnerID: i.User.OwnerID}
	}
}

type identityKey struct{}

func identityFrom(r *http.Request) *Identity {
	id, _ := r.Context().Value(identityKey{}).(*Identity)
	return id
}

func randomToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// limitAddress is the sign-in limiter's key for the request's address: the /64 for IPv6, which
// one client usually holds whole, else the address itself.
func limitAddress(r *http.Request) string {
	ip := clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "ip:" + ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return "ip:" + addr.String()
	}
	return "ip:" + netip.PrefixFrom(addr, 64).Masked().String()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// startSession issues a new session for user, replacing the request's old one if any. mfa
// says the second factor has passed (or none is needed).
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u store.User, mfa bool, impersonating int64) (*Identity, error) {
	if old, err := r.Cookie(cookieName); err == nil {
		if err := s.store.DeleteSession(r.Context(), hashToken(old.Value)); err != nil {
			return nil, err
		}
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken()
	if err != nil {
		return nil, err
	}
	now := s.now()
	ua := r.UserAgent()
	if len(ua) > userAgentMaxLen {
		ua = ua[:userAgentMaxLen]
	}
	se := store.Session{TokenHash: hashToken(token), UserID: u.ID, CreatedAt: now, LastSeen: now, IP: clientIP(r),
		UserAgent: ua, AuthAt: now, CSRFToken: csrf, Impersonating: impersonating}
	if mfa {
		se.MFAAt = now
	}
	if err := s.store.CreateSession(r.Context(), se); err != nil {
		return nil, err
	}
	setSessionCookie(w, token)
	return newIdentity(se, u), nil
}

func newIdentity(se store.Session, u store.User) *Identity {
	id := &Identity{User: u, Session: se, Pending: se.MFAAt.IsZero()}
	id.MustEnroll = !id.Pending && u.Role == store.RoleOwner && u.TOTPRequired && u.TOTPSecret == nil
	id.MustChangePassword = !id.Pending && u.MustChangePassword
	return id
}

// loadIdentity returns the request's live session, or nil, and records the activity when touch
// is set. Expired or orphaned sessions are deleted.
func (s *Server) loadIdentity(r *http.Request, touch bool) (*Identity, error) {
	c, err := r.Cookie(cookieName)
	if errors.Is(err, http.ErrNoCookie) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c.Value == "" {
		return nil, nil
	}
	ctx := r.Context()
	hash := hashToken(c.Value)
	se, err := s.store.GetSession(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(ctx, se.UserID)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Disabled {
		return nil, s.store.DeleteSession(ctx, hash)
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if s.expired(se) {
		return nil, s.store.DeleteSession(ctx, hash)
	}
	if touch && now.Sub(se.LastSeen) > touchInterval {
		if err := s.store.TouchSession(ctx, hash, now); err != nil {
			return nil, err
		}
		se.LastSeen = now
	}
	return newIdentity(se, u), nil
}

func (s *Server) expired(se store.Session) bool {
	now := s.now()
	return now.Sub(se.LastSeen) > idleLife || now.Sub(se.CreatedAt) > absoluteLife
}

// sessionLive reports whether the session a stream was opened with is still one guard would
// accept, as the same user and acting as the same owner.
func (s *Server) sessionLive(ctx context.Context, opened store.Session) (bool, error) {
	se, err := s.store.GetSession(ctx, opened.TokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	u, err := s.store.GetUser(ctx, se.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return se.UserID == opened.UserID && se.Impersonating == opened.Impersonating && !u.Disabled && !s.expired(se), nil
}

var stateChanging = map[string]bool{http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}

// guard wraps a route: it identifies the user, enforces the route's permission, checks
// Origin and the CSRF token on state-changing requests, and asks for step-up when needed.
func (s *Server) guard(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.loadIdentity(r, !rt.Passive)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if stateChanging[r.Method] {
			if r.Header.Get("Origin") != s.origin {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
			if err := s.readForm(w, r); err != nil {
				status := http.StatusBadRequest
				if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
					status = http.StatusRequestEntityTooLarge
				}
				http.Error(w, http.StatusText(status), status)
				return
			}
		}
		switch rt.Perm {
		case PermPublic:
		case PermPending:
			if id == nil || !id.Pending {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
		default:
			if id == nil || id.Pending {
				toLogin(w, r)
				return
			}
			if !id.Can(rt.Perm) {
				http.NotFound(w, r)
				return
			}
			if (id.MustEnroll || id.MustChangePassword) && !strings.HasPrefix(r.URL.Path, "/security") && r.URL.Path != "/logout" {
				http.Redirect(w, r, "/security", http.StatusSeeOther)
				return
			}
		}
		if stateChanging[r.Method] && id != nil {
			token := r.Header.Get(csrfHeader)
			if token == "" {
				token = r.PostFormValue(csrfField)
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(id.Session.CSRFToken)) != 1 {
				http.Error(w, "invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		ctx := context.WithValue(r.Context(), identityKey{}, id)
		ctx = context.WithValue(ctx, codeUseKey{}, &codeUse{})
		if rt.StepUp && s.now().Sub(id.Session.AuthAt) > stepUpWindow {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/reauth?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
				return
			}
			if !id.Admin() {
				s.askStepUp(w, r.WithContext(ctx), rt.Secret)
				return
			}
			// For an admin the admin window is the check, as for admin actions: open, from a
			// code or root's command line, it passes; closed, the form's code opens it.
			locked, err := s.adminLocked(r.WithContext(ctx))
			switch {
			case err != nil:
				s.serverError(w, r, err)
				return
			case locked && strings.TrimSpace(r.PostFormValue("totp")) != "":
				redirectError(w, r, localReferer(r), "That code did not work. Enter a current code from your authenticator.")
				return
			case locked:
				s.askStepUp(w, r.WithContext(ctx), rt.Secret)
				return
			}
		}
		rt.Handler(w, r.WithContext(ctx))
	})
}

// bodyReadTimeout bounds reading a form, so a client that sends one slowly cannot hold a
// connection for ever.
const bodyReadTimeout = 30 * time.Second

// readForm reads the whole body under a read deadline, then lifts it for the handler. ParseForm
// reads only a form, so the rest is drained too: a body left unread is discarded after the
// handler, and a slow one would hold the connection there. A failed read keeps the deadline and
// closes the connection rather than wait for a body that may never come.
func (s *Server) readForm(w http.ResponseWriter, r *http.Request) error {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.bodyTimeout))
	err := r.ParseForm()
	if err == nil {
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err != nil {
		w.Header().Set("Connection", "close")
		return err
	}
	_ = rc.SetReadDeadline(time.Time{})
	return nil
}

// toLogin sends a request without a session to the login page, which returns the user to the
// page they were on: the requested page, or for a form post or an htmx request the page that
// made it. htmx gets HX-Redirect, so the whole tab moves rather than one fragment.
func toLogin(w http.ResponseWriter, r *http.Request) {
	next := r.URL.RequestURI()
	htmx := r.Header.Get("HX-Request") == "true"
	if r.Method != http.MethodGet || htmx {
		next = localReferer(r)
	}
	target := "/login"
	if next = safeNext(next); next != "/" {
		target += "?next=" + url.QueryEscape(next)
	}
	if htmx {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// afterLogin is where a signed-in user goes: a safe next path, or the dashboard.
func afterLogin(next string) string {
	if next = safeNext(next); next == "/" {
		return "/dashboard"
	}
	return next
}

// withNext appends a next path to path when there is one worth keeping.
func withNext(path, next string) string {
	if next = safeNext(next); next == "/" {
		return path
	}
	return path + "?next=" + url.QueryEscape(next)
}

// localReferer returns the path of a same-origin Referer, or "/".
func localReferer(r *http.Request) string {
	u, err := url.Parse(r.Referer())
	if err != nil || u.Path == "" {
		return "/"
	}
	// Only the tab: a message in the rest of the query would show again.
	if tab := u.Query().Get("tab"); tab != "" {
		return safeNext(u.Path + "?tab=" + url.QueryEscape(tab))
	}
	return safeNext(u.Path)
}

// safeNext keeps redirects on the panel: a path starting with one slash, nothing else. A
// control character is refused, since browsers drop tabs and newlines from a URL and would
// turn "/\t/host" into "//host".
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsRune(next, '\\') ||
		strings.ContainsFunc(next, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return "/"
	}
	return next
}
