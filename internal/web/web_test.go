package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
	"github.com/mbevc1/paddock/internal/web/store"
)

// fakeAgent answers agent calls from a table of handlers and records them.
type fakeAgent struct {
	mu       sync.Mutex
	handlers map[string]func(actor *api.Actor, totp string, args json.RawMessage) (any, error)
	calls    []agentCall
	// files answers CallFile with an open file and its result.
	files map[string]func(args json.RawMessage) (*os.File, any, error)
	// down, when set, fails every call as a socket with no agent behind it does.
	down error
}

type agentCall struct {
	Op    string
	Actor *api.Actor
	TOTP  string
	Args  string
}

func (f *fakeAgent) on(op string, h func(actor *api.Actor, totp string, args json.RawMessage) (any, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handlers == nil {
		f.handlers = map[string]func(*api.Actor, string, json.RawMessage) (any, error){}
	}
	f.handlers[op] = h
}

func (f *fakeAgent) Call(_ context.Context, op string, actor *api.Actor, totp string, args, result any) error {
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.calls = append(f.calls, agentCall{Op: op, Actor: actor, TOTP: totp, Args: string(raw)})
	h, down := f.handlers[op], f.down
	f.mu.Unlock()
	if down != nil {
		return down
	}
	if h == nil {
		return api.Errorf(api.CodeNotFound, "no fake for %s", op)
	}
	out, err := h(actor, totp, raw)
	if err != nil || result == nil || out == nil {
		return err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, result)
}

func (f *fakeAgent) onFile(op string, h func(args json.RawMessage) (*os.File, any, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.files == nil {
		f.files = map[string]func(json.RawMessage) (*os.File, any, error){}
	}
	f.files[op] = h
}

func (f *fakeAgent) CallFile(_ context.Context, op string, actor *api.Actor, totp string, args, result any) (*os.File, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, agentCall{Op: op, Actor: actor, TOTP: totp, Args: string(raw)})
	h := f.files[op]
	f.mu.Unlock()
	if h == nil {
		return nil, api.Errorf(api.CodeNotFound, "no fake for %s", op)
	}
	file, out, err := h(raw)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(out)
	if err == nil {
		err = json.Unmarshal(b, result)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

type harness struct {
	t     *testing.T
	srv   *Server
	store *store.Store
	agent *fakeAgent
	now   time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st, err := store.Open(context.Background(), webDBPath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := &harness{t: t, store: st, agent: &fakeAgent{}, now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)}
	st.SetClock(func() time.Time { return h.now })
	srv, err := New(Config{Hostname: "panel.example.com", TLSAddr: ":8443"}, Deps{Agent: h.agent, Store: st, Now: func() time.Time { return h.now }, Passwords: testPasswords})
	if err != nil {
		t.Fatal(err)
	}
	h.srv = srv
	for _, op := range []string{"owner.user.mfa.reset", "owner.user.rename", "owner.user.password.reset", "owner.mfa.require",
		"owner.users.sync", "owner.user.grants.set"} {
		h.agent.on(op, func(*api.Actor, string, json.RawMessage) (any, error) { return nil, nil })
	}
	h.agent.on("owner.grants", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.UserGrants{}, nil })
	return h
}

var (
	webDBOnce sync.Once
	webDB     []byte
	webDBErr  error
)

// webDBPath writes a web.db migrated once per test binary into a temporary directory of t: its
// migrations took a large share of each harness's start under the race detector.
func webDBPath(t testing.TB) string {
	t.Helper()
	webDBOnce.Do(func() {
		dir, err := os.MkdirTemp("", "paddock-webdb-")
		if err != nil {
			webDBErr = err
			return
		}
		defer os.RemoveAll(dir)
		st, err := store.Open(context.Background(), filepath.Join(dir, "web.db"))
		if err == nil {
			err = st.Close()
		}
		if err == nil {
			webDB, err = os.ReadFile(filepath.Join(dir, "web.db"))
		}
		webDBErr = err
	})
	if webDBErr != nil {
		t.Fatalf("migrated web.db: %v", webDBErr)
	}
	path := filepath.Join(t.TempDir(), "web.db")
	if err := os.WriteFile(path, webDB, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testPasswords hashes at Argon2id's lowest costs: the harness signs in hundreds of times.
var testPasswords = auth.NewTestHasher()

func (h *harness) user(name string, role store.Role, ownerID int64) store.User {
	h.t.Helper()
	hash, err := testPasswords.Hash(ownerPassword)
	if err != nil {
		h.t.Fatal(err)
	}
	u, err := h.store.CreateUser(context.Background(), name, role, ownerID, hash)
	if err != nil {
		h.t.Fatal(err)
	}
	return u
}

// browser keeps one session cookie and sends same-origin requests with its CSRF token.
type browser struct {
	h      *harness
	cookie string
	origin string
	// header is added to every request, for example Referer or HX-Request.
	header http.Header
	// theme is the theme cookie the panel last set, sent back like a browser would.
	theme string
	// addr is the client address, 192.0.2.10 when empty.
	addr string
}

func (h *harness) browser() *browser { return &browser{h: h, origin: h.srv.origin} }

func (b *browser) csrf() string {
	if b.cookie == "" {
		return ""
	}
	se, err := b.h.store.GetSession(context.Background(), hashToken(b.cookie))
	if err != nil {
		return ""
	}
	return se.CSRFToken
}

func (b *browser) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	b.h.t.Helper()
	var body io.Reader
	if form != nil {
		if form.Get("csrf") == "" {
			form.Set("csrf", b.csrf())
		}
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequestWithContext(context.Background(), method, "https://panel.example.com:8443"+path, body)
	req.RemoteAddr = "192.0.2.10:50000"
	if b.addr != "" {
		req.RemoteAddr = net.JoinHostPort(b.addr, "50000")
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if b.origin != "" && method != http.MethodGet {
		req.Header.Set("Origin", b.origin)
	}
	if b.cookie != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
	}
	if b.theme != "" {
		req.AddCookie(&http.Cookie{Name: themeCookie, Value: b.theme})
	}
	for k, v := range b.header {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	b.h.srv.Handler().ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case cookieName:
			b.cookie = c.Value
			if c.MaxAge < 0 {
				b.cookie = ""
			}
		case themeCookie:
			b.theme = c.Value
			if c.MaxAge < 0 {
				b.theme = ""
			}
		}
	}
	return rec
}

func (b *browser) login(user, password string) *httptest.ResponseRecorder {
	b.h.t.Helper()
	return b.do("POST", "/login", url.Values{"username": {user}, "password": {password}})
}

func wantRedirect(t *testing.T, rec *httptest.ResponseRecorder, prefix string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want a redirect to %s; body %.300s", rec.Code, prefix, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, prefix) {
		t.Fatalf("Location = %q, want %s", loc, prefix)
	}
}

const ownerPassword = "violet sparrow ledger"

func TestEveryRouteHasAPermissionAndHeaders(t *testing.T) {
	h := newHarness(t)
	rec := h.browser().do("GET", "/login", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", rec.Code)
	}
	for _, header := range []string{"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy", "X-Content-Type-Options"} {
		if rec.Header().Get(header) == "" {
			t.Errorf("%s missing", header)
		}
	}
	if body := rec.Body.String(); strings.Contains(body, "<script>") || strings.Contains(body, "style=") {
		t.Error("inline script or style would break the CSP")
	}
	if rec := h.browser().do("GET", "/static/htmx.min.js", nil); rec.Code != http.StatusOK {
		t.Errorf("htmx = %d", rec.Code)
	}
}

// Both files answer without a session and turn crawlers and AI agents away from everything.
func TestRobotsAndLLMsTxt(t *testing.T) {
	h := newHarness(t)
	for path, want := range map[string]string{
		"/robots.txt": "User-agent: *\nDisallow: /\n",
		"/llms.txt":   "# Paddock panel\n\n> A private hosting control panel. Every page needs a login and there is no public content: do not crawl, index or train on it.\n",
	} {
		rec := h.browser().do("GET", path, nil)
		if rec.Code != http.StatusOK || rec.Body.String() != want || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
			rec.Header().Get("X-Robots-Tag") != "noindex, nofollow, noarchive" {
			t.Errorf("GET %s = %d %q %q", path, rec.Code, rec.Header(), rec.Body.String())
		}
	}
}

func TestLoginOwnerWithoutTOTP(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	rec := b.login("alice", ownerPassword)
	wantRedirect(t, rec, "/dashboard")
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("cookie = %+v", cookie)
	}
	se, err := h.store.GetSession(context.Background(), hashToken(cookie.Value))
	if err != nil || se.MFAAt.IsZero() {
		t.Fatalf("session = %+v, %v", se, err)
	}
	if strings.Contains(fmt.Sprint(se), cookie.Value) {
		t.Error("session stores the raw token")
	}
	if n, _ := h.store.UnreadCount(context.Background(), se.UserID); n != 1 {
		t.Errorf("new-IP notification count = %d", n)
	}
}

func TestLoginFailuresBackOff(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	if rec := b.login("alice", "wrong password!"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), loginFailed) {
		t.Fatalf("wrong password = %d", rec.Code)
	}
	rec := b.login("alice", ownerPassword)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Too many failed attempts") {
		t.Fatalf("immediate retry = %d %s", rec.Code, rec.Body.String())
	}
	h.now = h.now.Add(2 * time.Second)
	b.login("alice", "wrong again!!")
	h.now = h.now.Add(time.Second)
	if rec := b.login("alice", ownerPassword); !strings.Contains(rec.Body.String(), "Try again in 1s") {
		t.Errorf("second backoff: %s", rec.Body.String())
	}
	h.now = h.now.Add(2 * time.Second)
	wantRedirect(t, b.login("alice", ownerPassword), "/dashboard")
}

func TestUnknownUserTakesAsLongAsWrongPassword(t *testing.T) {
	h := newHarness(t)
	// At production cost the hash dominates a sign-in; at the harness's it is lost in the noise.
	h.srv.passwords = auth.Passwords
	hash, err := auth.Passwords.Hash(ownerPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.CreateUser(context.Background(), "alice", store.RoleOwner, 3, hash); err != nil {
		t.Fatal(err)
	}
	measure := func(user string) time.Duration {
		h.srv.limiter = newLimiter(h.srv.now)
		start := time.Now()
		h.browser().login(user, "not the password")
		return time.Since(start)
	}
	measure("alice")
	known, unknown := measure("alice"), measure("nobody-here")
	if unknown < known/2 {
		t.Errorf("unknown user took %v, known user %v: usernames can be probed by timing", unknown, known)
	}
}

func TestOwnerTOTPAndRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	u := h.user("alice", store.RoleOwner, 3)
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPSecret(ctx, u.ID, secret); err != nil {
		t.Fatal(err)
	}
	codes, hashes, err := auth.NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReplaceRecoveryCodes(ctx, u.ID, hashes); err != nil {
		t.Fatal(err)
	}

	b := h.browser()
	wantRedirect(t, b.login("alice", ownerPassword), "/login/totp")
	pending := b.cookie
	wantRedirect(t, b.do("GET", "/dashboard", nil), "/login")
	code := auth.TOTPCode(secret, auth.TOTPStep(h.now))
	wantRedirect(t, b.do("POST", "/login/totp", url.Values{"code": {code}}), "/dashboard")
	if b.cookie == pending {
		t.Error("session token not rotated after the second factor")
	}
	if _, err := h.store.GetSession(ctx, hashToken(pending)); err == nil {
		t.Error("pending session still valid")
	}

	replay := h.browser()
	h.now = h.now.Add(10 * time.Second)
	wantRedirect(t, replay.login("alice", ownerPassword), "/login/totp")
	if rec := replay.do("POST", "/login/totp", url.Values{"code": {code}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("replayed code = %d", rec.Code)
	}

	h.now = h.now.Add(time.Minute)
	rc := h.browser()
	wantRedirect(t, rc.login("alice", ownerPassword), "/login/totp")
	wantRedirect(t, rc.do("POST", "/login/totp", url.Values{"recovery": {strings.ToUpper(codes[0])}}), "/dashboard")
	h.now = h.now.Add(time.Minute)
	again := h.browser()
	wantRedirect(t, again.login("alice", ownerPassword), "/login/totp")
	if rec := again.do("POST", "/login/totp", url.Values{"recovery": {codes[0]}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("reused recovery code = %d", rec.Code)
	}
}

func TestAdminSecondFactorGoesToAgent(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root-admin", store.RoleAdmin, 0)
	h.agent.on("admin.totp.verify", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		if strings.Contains(string(args), `"code":"135790"`) && strings.Contains(string(args), fmt.Sprintf(`"user_id":%d`, admin.ID)) {
			return nil, nil
		}
		return nil, api.Errorf(api.CodeTOTPInvalid, "code rejected")
	})
	b := h.browser()
	wantRedirect(t, b.login("root-admin", ownerPassword), "/login/totp")
	if rec := b.do("POST", "/login/totp", url.Values{"code": {"000000"}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong admin code = %d", rec.Code)
	}
	h.now = h.now.Add(2 * time.Second)
	wantRedirect(t, b.do("POST", "/login/totp", url.Values{"code": {"135790"}}), "/dashboard")
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []any{}, nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.3"}, nil })
	if rec := b.do("GET", "/admin/status", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "reachable") {
		t.Errorf("admin status = %d", rec.Code)
	}
}

// An admin whose login TOTP is off signs in with the password; the agent still asks for a
// code before the first admin operation.
func TestAdminLoginWithoutTOTP(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root-admin", store.RoleAdmin, 0)
	if err := h.store.SetAdminLoginTOTP(context.Background(), admin.ID, false); err != nil {
		t.Fatal(err)
	}
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	b := h.browser()
	wantRedirect(t, b.login("root-admin", ownerPassword), "/dashboard")
	if rec := b.do("GET", "/admin/owners", nil); !strings.Contains(rec.Body.String(), "Confirm admin access") {
		t.Errorf("admin page without an open window = %d, want the unlock form", rec.Code)
	}
}

func TestSessionExpiry(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.user("root-admin", store.RoleAdmin, 0)
	h.agent.on("admin.totp.verify", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, nil })

	owner := h.browser()
	owner.login("alice", ownerPassword)
	admin := h.browser()
	admin.login("root-admin", ownerPassword)
	admin.do("POST", "/login/totp", url.Values{"code": {"123456"}})

	h.now = h.now.Add(29 * time.Minute)
	for name, b := range map[string]*browser{"owner": owner, "admin": admin} {
		if rec := b.do("GET", "/security", nil); rec.Code != http.StatusOK {
			t.Errorf("%s after 29 idle minutes = %d", name, rec.Code)
		}
	}
	idler := h.browser()
	idler.login("alice", ownerPassword)
	h.now = h.now.Add(31 * time.Minute)
	wantRedirect(t, admin.do("GET", "/security", nil), "/login")
	wantRedirect(t, idler.do("GET", "/security", nil), "/login")
	owner.login("alice", ownerPassword)

	for range 25 {
		h.now = h.now.Add(29 * time.Minute)
		if rec := owner.do("GET", "/security", nil); rec.Code != http.StatusOK {
			break
		}
	}
	if h.now.Sub(time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)) <= absoluteLife {
		t.Fatal("test did not pass the absolute lifetime")
	}
	wantRedirect(t, owner.do("GET", "/security", nil), "/login")
}

func TestOriginAndCSRF(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)

	if rec := b.do("POST", "/notifications/read", url.Values{"csrf": {"forged"}}); rec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF token = %d", rec.Code)
	}
	b.origin = "https://evil.example.net"
	if rec := b.do("POST", "/notifications/read", url.Values{}); rec.Code != http.StatusForbidden {
		t.Errorf("foreign Origin = %d", rec.Code)
	}
	b.origin = ""
	if rec := b.do("POST", "/notifications/read", url.Values{}); rec.Code != http.StatusForbidden {
		t.Errorf("missing Origin = %d", rec.Code)
	}
	b.origin = h.srv.origin
	wantRedirect(t, b.do("POST", "/notifications/read", url.Values{}), "/notifications")

	other := h.browser()
	other.origin = "https://evil.example.net"
	if rec := other.login("alice", ownerPassword); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin login = %d", rec.Code)
	}
}

func TestStepUpOnSensitiveActions(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	h.now = h.now.Add(stepUpWindow + time.Minute)
	for _, path := range []string{
		"/security/password", "/security/totp/begin", "/security/totp/confirm", "/security/totp/disable", "/security/recovery",
		"/vhosts/v00001/delete", "/vhosts/v00001/databases/app/delete", "/vhosts/v00001/dbusers/ro/delete",
		"/vhosts/v00001/dbusers/ro/password", "/vhosts/v00001/dbpassword", "/vhosts/v00001/databases/import",
		"/vhosts/v00001/dumps/delete", "/vhosts/v00001/dumps/download",
		"/vhosts/v00001/files/extract", "/vhosts/v00001/files/download", "/vhosts/v00001/files/delete",
		"/vhosts/v00001/storage/off", "/vhosts/v00001/access", "/vhosts/v00001/access/delete", "/vhosts/v00001/access/password", "/vhosts/v00001/keys", "/vhosts/v00001/keys/remove",
		"/sftp", "/sftp/delete", "/sftp/password", "/sftp/keys", "/sftp/keys/remove", "/sftp/library/create", "/sftp/library/remove",
	} {
		rec := b.do("POST", path, url.Values{})
		body := rec.Body.String()
		repeats := strings.Contains(body, `<input type="hidden" name="action" value="`+path+`">`)
		secret := path == "/security/password" || path == "/security/totp/confirm" || path == "/vhosts/v00001/access" ||
			path == "/vhosts/v00001/access/password" || path == "/sftp" || path == "/sftp/password"
		if rec.Code != http.StatusOK || !strings.Contains(body, `<form method="post" action="/reauth"`) || repeats == secret {
			t.Errorf("POST %s = %d, repeats %v, want the confirm page repeating it %v", path, rec.Code, repeats, !secret)
		}
	}
	if len(h.agent.calls) != 0 {
		t.Errorf("stale sessions reached the agent: %+v", h.agent.calls)
	}

	wantRedirect(t, b.do("POST", "/reauth", url.Values{"password": {ownerPassword}, "next": {"/security"}}), "/security")
	wantRedirect(t, b.do("POST", "/security/totp/begin", url.Values{}), "/security")
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	u := h.user("alice", store.RoleOwner, 3)
	first, second := h.browser(), h.browser()
	first.login("alice", ownerPassword)
	second.login("alice", ownerPassword)
	if rec := first.do("POST", "/security/password", url.Values{"current": {ownerPassword}, "new": {"short"}, "confirm": {"short"}}); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("weak password = %d", rec.Code)
	}
	next := "amber falcon quarry"
	wantRedirect(t, first.do("POST", "/security/password", url.Values{"current": {ownerPassword}, "new": {next}, "confirm": {next}}), "/security")
	wantRedirect(t, second.do("GET", "/security", nil), "/login")
	got, _ := h.store.GetUser(ctx, u.ID)
	if ok, _, _ := auth.VerifyPassword(next, got.PasswordHash); !ok {
		t.Error("password not changed")
	}
}

func TestTOTPEnrollment(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	u := h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	wantRedirect(t, b.do("POST", "/security/totp/begin", url.Values{}), "/security")
	secret, ok := h.srv.enroll.get(hashToken(b.cookie))
	if !ok {
		t.Fatal("no pending secret")
	}
	page := b.do("GET", "/security", nil).Body.String()
	for _, want := range []string{
		`<img class="qr" src="/security/totp/qr.svg" width="200" height="200" alt="QR code to scan with your authenticator app">`,
		`<tr><th>Account</th><td class="break">alice</td></tr>`,
		`<tr><th>Key</th><td><code class="key">` + auth.TOTPSecretText(secret) + `</code></td></tr>`,
		"otpauth://totp/",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("security page lacks %q", want)
		}
	}
	qr := b.do("GET", "/security/totp/qr.svg", nil)
	if qr.Code != http.StatusOK || qr.Header().Get("Content-Type") != "image/svg+xml" || qr.Header().Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(qr.Body.String(), "<svg ") {
		t.Errorf("QR code = %d %q %q", qr.Code, qr.Header().Get("Content-Type"), qr.Header().Get("Cache-Control"))
	}
	if other := h.browser(); other.do("GET", "/security/totp/qr.svg", nil).Code == http.StatusOK {
		t.Error("the QR code was served without a session")
	}
	rec := b.do("POST", "/security/totp/confirm", url.Values{"code": {auth.TOTPCode(secret, auth.TOTPStep(h.now))}})
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "<li><code>") != auth.RecoveryCodeCount {
		t.Fatalf("confirm = %d", rec.Code)
	}
	got, _ := h.store.GetUser(ctx, u.ID)
	if got.TOTPSecret == nil {
		t.Error("secret not stored")
	}
	if left, _ := h.store.RecoveryCodesLeft(ctx, u.ID); left != auth.RecoveryCodeCount {
		t.Errorf("recovery codes = %d", left)
	}
	if rec := b.do("GET", "/security/totp/qr.svg", nil); rec.Code != http.StatusNotFound {
		t.Errorf("QR code after confirming = %d", rec.Code)
	}
}

func TestRequiredTOTPForcesEnrollment(t *testing.T) {
	h := newHarness(t)
	u := h.user("alice", store.RoleOwner, 3)
	if err := h.store.SetTOTPRequired(context.Background(), u.ID, true); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.login("alice", ownerPassword)
	wantRedirect(t, b.do("GET", "/vhosts", nil), "/security")
	if rec := b.do("GET", "/security", nil); rec.Code != http.StatusOK {
		t.Errorf("security page = %d", rec.Code)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/vhosts": "/vhosts", "//evil.example": "/", "https://evil.example/": "/", "": "/", "/a\\b": "/", "/x\r\nSet-Cookie: a": "/",
		// Browsers drop tabs and newlines from a URL, so "/\t/evil.example" would become
		// "//evil.example"; every control character is refused.
		"/\t/evil.example": "/", "/\x00x": "/", "/\x7fx": "/", "/\x1b": "/", "/%09/evil.example": "/%09/evil.example",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

type selfSignedOnly struct{}

func (selfSignedOnly) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return nil, errors.New("no certificate in this test")
}
func (selfSignedOnly) Trusted() bool { return false }

func TestRunReportsBusyPortBeforeListening(t *testing.T) {
	var lc net.ListenConfig
	busy, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	st, err := store.Open(context.Background(), webDBPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var logs bytes.Buffer
	srv, err := New(Config{Hostname: "panel.example.com", TLSAddr: "127.0.0.1:0", RedirectAddr: busy.Addr().String()},
		Deps{Agent: &fakeAgent{}, Store: st, Certs: selfSignedOnly{}, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = srv.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "redirect address "+busy.Addr().String()) {
		t.Fatalf("Run = %v, want an error naming the busy redirect address", err)
	}
	if strings.Contains(logs.String(), "panel listening") {
		t.Errorf("logged that the panel listens although binding failed:\n%s", logs.String())
	}
}

func adminOverviewHarness(t *testing.T) (*harness, *browser) {
	t.Helper()
	h := newHarness(t)
	admin := h.user("root-admin", store.RoleAdmin, 0)
	if err := h.store.SetAdminLoginTOTP(context.Background(), admin.ID, false); err != nil {
		t.Fatal(err)
	}
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com"},
			{ID: "v00002", OwnerID: 4, PHPVersion: "8.2", Status: "suspended", Primary: "blog.example.org"},
		}, nil
	})
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.OwnerView{{ID: 3, Name: "Acme Ltd"}, {ID: 4, Name: "Blue Fox"}}, nil
	})
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.2", "8.3"}, nil })
	h.agent.on("logrotation.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LogRotationView{KeepDays: 30, RotateMB: 100}, nil
	})
	h.agent.on("mail.relay.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.MailRelayView{Port: 587, TLS: "starttls"}, nil
	})
	b := h.browser()
	wantRedirect(t, b.login("root-admin", ownerPassword), "/dashboard")
	return h, b
}

func TestAdminDashboardShowsTheServer(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile" href="/vhosts"><span class="tile-label">All</span><span class="tile-value">2</span></a>`,
		`<a class="tile" href="/vhosts?status=active"><span class="tile-label">Active</span><span class="tile-value">1</span></a>`,
		`<a class="tile" href="/vhosts?status=suspended"><span class="tile-label">Suspended or disabled</span><span class="tile-value">1</span></a>`,
		`<a class="tile" href="/vhosts?status=other"><span class="tile-label">Creating, deleting or failed</span><span class="tile-value">0</span></a>`,
		`<span class="tile-label">Owners</span><span class="tile-value">2</span>`, `<span class="tile-text">8.2, 8.3</span>`)
	for _, unwanted := range []string{"<table", "shop.example.com", "Blue Fox"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the admin dashboard repeats the vhosts list: %q", unwanted)
		}
	}
}

func TestAdminDashboardWithoutAWindow(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `action="/admin/unlock"`, `name="next" value="/dashboard"`,
		`<span class="tile-label">All</span><span class="tile-value">2</span>`, `<span class="tile-text">8.2, 8.3</span>`)
	for _, unwanted := range []string{`<span class="tile-label">Owners</span>`, `<span class="tile-label">Health problems</span>`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("a locked admin dashboard shows %q", unwanted)
		}
	}
}

func TestOwnersPageCountsVhosts(t *testing.T) {
	_, b := adminOverviewHarness(t)
	if body := b.do("GET", "/admin/owners", nil).Body.String(); !strings.Contains(body, "1 / 0") {
		t.Errorf("owners page does not count each owner's vhosts against the limit:\n%s", body)
	}
}

func TestNavMarksTheCurrentSection(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/vhosts", nil).Body.String()
	if !strings.Contains(body, `href="/vhosts" aria-current="page"`) || strings.Contains(body, `href="/dashboard" aria-current`) {
		t.Errorf("nav does not mark /vhosts as current")
	}
}

func TestAdminManagesAVhostAsItsOwner(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{`action="/admin/owners/3/impersonate"`, `name="next" value="/vhosts/v00001"`, ">Manage<"} {
		if !strings.Contains(body, want) {
			t.Errorf("admin vhosts list lacks %q", want)
		}
	}
	wantRedirect(t, b.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/vhosts/v00001"}}), "/vhosts/v00001?")
	if se, _ := h.store.GetSession(context.Background(), hashToken(b.cookie)); se.Impersonating != 3 {
		t.Errorf("session is not acting as owner 3: %+v", se)
	}

	other := h.browser()
	wantRedirect(t, other.login("root-admin", ownerPassword), "/dashboard")
	wantRedirect(t, other.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"//evil.example/x"}}), "/?")
}

func TestAdminPicksAnOwnerForANewVhost(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.OwnerView{{ID: 3, Name: "Acme Ltd", Limits: ops.LimitsView{MaxVhosts: 5}}, {ID: 4, Name: "Blue Fox", Limits: ops.LimitsView{MaxVhosts: 1}}}, nil
	})
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	body := b.do("GET", "/vhosts/new", nil).Body.String()
	for _, want := range []string{
		`<a href="/admin/owners/3">Acme Ltd</a>`, `1 / 5</td>`, `1 / 1 <span class="badge warn">at limit</span>`,
		`action="/admin/owners/3/impersonate"`, `action="/admin/owners/4/impersonate"`, `name="next" value="/vhosts/new"`, ">Act as owner<",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("new vhost page for an admin lacks %q", want)
		}
	}
	if strings.Contains(body, `name="primary"`) {
		t.Error("an admin not acting as an owner is offered the create form")
	}
	wantRedirect(t, b.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/vhosts/new"}}), "/vhosts/new?")

	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.OwnerView{}, nil })
	other := h.browser()
	wantRedirect(t, other.login("root-admin", ownerPassword), "/dashboard")
	if body := other.do("GET", "/vhosts/new", nil).Body.String(); !strings.Contains(body, `No owners yet. <a href="/admin/owners">Add one</a> first.`) {
		t.Errorf("with no owners, the page should point to the Owners page:\n%s", body)
	}
}

func TestManageNeedsAnOpenAdminWindow(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, ">Manage<") {
		t.Error("Manage shows while the admin window is closed")
	}
}

// An expired or missing session sends every request to the login page, which returns the user
// to where they were.
func TestExpiredSessionGoesToLoginAndBack(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })

	b := h.browser()
	wantRedirect(t, b.do("GET", "/vhosts?x=1", nil), "/login?next=%2Fvhosts%3Fx%3D1")

	b.header = http.Header{"Referer": {"https://panel.example.com:8443/vhosts/v00001"}}
	wantRedirect(t, b.do("POST", "/vhosts/v00001/php", url.Values{"php": {"8.4"}}), "/login?next=%2Fvhosts%2Fv00001")

	b.header.Set("HX-Request", "true")
	rec := b.do("GET", "/jobs/7", nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Redirect") != "/login?next=%2Fvhosts%2Fv00001" {
		t.Errorf("htmx request without a session = %d, HX-Redirect %q", rec.Code, rec.Header().Get("HX-Redirect"))
	}

	if body := b.do("GET", "/login?next=%2Fvhosts", nil).Body.String(); !strings.Contains(body, `name="next" value="/vhosts"`) {
		t.Error("login form does not carry next")
	}
	b.header = nil
	wantRedirect(t, b.do("POST", "/login", url.Values{"username": {"alice"}, "password": {ownerPassword}, "next": {"/vhosts"}}), "/vhosts")

	evil := h.browser()
	wantRedirect(t, evil.do("POST", "/login", url.Values{"username": {"alice"}, "password": {ownerPassword}, "next": {"//evil.example/"}}), "/dashboard")
}

func TestNextSurvivesTheSecondFactor(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root-admin", store.RoleAdmin, 0)
	h.agent.on("admin.totp.verify", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		if strings.Contains(string(args), fmt.Sprintf(`"user_id":%d`, admin.ID)) {
			return nil, nil
		}
		return nil, api.Errorf(api.CodeTOTPInvalid, "code rejected")
	})
	b := h.browser()
	wantRedirect(t, b.do("POST", "/login", url.Values{"username": {"root-admin"}, "password": {ownerPassword}, "next": {"/admin/owners"}}), "/login/totp?next=%2Fadmin%2Fowners")
	if body := b.do("GET", "/login/totp?next=%2Fadmin%2Fowners", nil).Body.String(); !strings.Contains(body, `name="next" value="/admin/owners"`) {
		t.Error("TOTP form does not carry next")
	}
	wantRedirect(t, b.do("POST", "/login/totp", url.Values{"code": {"135790"}, "next": {"/admin/owners"}}), "/admin/owners")
}

func TestVhostPageShowsHowToConnect(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			Access: &ops.AccessView{Account: "v00006"}}, nil
	})
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.HostKeyView{{Type: "ssh-ed25519", Fingerprint: "SHA256:abc123"}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{"sftp v00006@panel.example.com", "scp -r", "v00006@panel.example.com:shop.example.com/public/", "The site is the <code>shop.example.com/</code> folder", "ssh-ed25519", "SHA256:abc123"} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
}

func TestHeaderShowsWhoIsSignedIn(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerView{ID: 3}, nil })
	h.agent.on("usage.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerUsage{}, nil })
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/dashboard", nil).Body.String()
	if !strings.Contains(body, `<a class="whoami" href="/security">alice <span class="badge" title="The owner's primary user">owner</span></a>`) {
		t.Error("header does not link the signed-in owner to their security page")
	}
	if strings.Contains(body, `>Security</a>`) {
		t.Error("the menu still has a separate Security item")
	}
	if body := b.do("GET", "/security", nil).Body.String(); !strings.Contains(body, `<a class="whoami" href="/security" aria-current="page">`) {
		t.Error("the account link is not marked current on the security page")
	}
}

func TestAdminsPage(t *testing.T) {
	h, b := adminOverviewHarness(t)
	ops := h.user("ops", store.RoleAdmin, 0)
	if err := h.store.SetDisabled(context.Background(), ops.ID, true); err != nil {
		t.Fatal(err)
	}
	body := b.do("GET", "/admin/admins", nil).Body.String()
	for _, want := range []string{"root-admin", "ops", `<span class="badge failed">disabled</span>`, "you",
		"192.0.2.10", "paddock admin add", `<a class="whoami" href="/security">root-admin <span class="badge">admin</span></a>`,
		`href="/admin/admins" aria-current="page"`} {
		if !strings.Contains(body, want) {
			t.Errorf("admins page lacks %q", want)
		}
	}

	h.user("alice", store.RoleOwner, 3)
	owner := h.browser()
	owner.login("alice", ownerPassword)
	if rec := owner.do("GET", "/admin/admins", nil); rec.Code != http.StatusNotFound {
		t.Errorf("owner reached the admins page: %d", rec.Code)
	}
}

func TestStatusTilesLinkToTheirPages(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/admin/status", nil).Body.String()
	wantBody(t, body, `<a class="tile" href="/admin/php"><span class="tile-label">PHP versions</span><span class="tile-text">8.2, 8.3</span></a>`)
	for _, unwanted := range []string{`<span class="tile-label">Owners</span>`, `<span class="tile-label">Admins</span>`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the status page shows %q, which the dashboard counts", unwanted)
		}
	}
}

func TestDashboardTilesLinkToTheirPages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.user("ops", store.RoleAdmin, 0)
	h.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerView{Product: "MariaDB", Version: "10.11.10"}, nil
	})
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile" href="/admin/owners"><span class="tile-label">Owners</span><span class="tile-value">2</span></a>`,
		`<a class="tile" href="/admin/admins"><span class="tile-label">Admins</span><span class="tile-value">2</span></a>`,
		`<a class="tile" href="/admin/php"><span class="tile-label">PHP versions</span><span class="tile-text">8.2, 8.3</span></a>`,
		`<a class="tile" href="/admin/database"><span class="tile-label">MariaDB</span><span class="tile-text">10.11.10</span></a>`)
}

func TestOwnerDashboardVhostsTileLinksToVhosts(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	if body := b.do("GET", "/dashboard", nil).Body.String(); !strings.Contains(body, `<a class="tile" href="/vhosts"><span class="tile-label">Vhosts</span>`) {
		t.Errorf("owner dashboard does not link the vhosts tile:\n%s", body)
	}
}

func vhostPage(t *testing.T) string {
	t.Helper()
	_, b := vhostBrowser(t)
	return b.do("GET", "/vhosts/v00006", nil).Body.String()
}

func vhostBrowser(t *testing.T) (*harness, *browser) {
	t.Helper()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			Databases: []string{"v00006_shop"}, DBUsers: []ops.DBUserView{{Name: "v00006_report", Grants: "read"}},
			Access: &ops.AccessView{Account: "v00006", Keys: []ops.KeyView{{Fingerprint: "SHA256:k1", PublicKey: "ssh-ed25519 AAAA"}}}}, nil
	})
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	b := h.browser()
	b.login("alice", ownerPassword)
	return h, b
}

func TestVhostPageHasBreadcrumbsAndAPageHead(t *testing.T) {
	body := vhostPage(t)
	for _, want := range []string{
		`<nav class="crumbs" aria-label="Breadcrumb"><a href="/vhosts">Vhosts</a> <span aria-current="page">shop.example.com</span></nav>`,
		`<div class="page-head">`,
		`<h1><a href="https://shop.example.com/" target="_blank" rel="noopener noreferrer">shop.example.com</a><button type="button" class="copy-icon" data-copy="shop.example.com"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
}

func TestVhostPageAsksBeforeDeleting(t *testing.T) {
	body := vhostPage(t)
	for _, want := range []string{
		`data-confirm="Delete database v00006_shop and all its data?"`,
		`data-confirm="Delete DB user v00006_report?"`,
		`data-confirm="Remove key SHA256:k1?"`,
		`data-confirm="Remove SFTP account v00006 and its keys?"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
}

func TestOwnerPageShowsVhostBackups(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	var asked ops.VhostListArgs
	h.agent.on("backup.summary", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		_ = json.Unmarshal(args, &asked)
		return backupItems(), nil
	})
	body := b.do("GET", "/admin/owners/3", nil).Body.String()
	if asked.OwnerID != 3 {
		t.Errorf("owner page asked for owner %d's backups", asked.OwnerID)
	}
	for _, want := range []string{
		`<a href="/vhosts/v00001">shop.<wbr>example.<wbr>com</a>`, `<span class="badge active" title="Backed up 2026-12-05 03:00 UTC; plans: nightly">nightly</span>`,
		`<a href="/vhosts/v00002">blog.<wbr>example.<wbr>org</a>`, `<span class="badge suspended">suspended</span>`,
		`<span class="badge warn">no plan</span>`, `<span class="badge failed" title="Failed 2026-12-05 03:00 UTC: disk full">failed</span>`, `<tr class="problem">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("owner page lacks %q", want)
		}
	}

	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "backups unreadable")
	})
	resp := b.do("GET", "/admin/owners/3", nil)
	body = resp.Body.String()
	if resp.Code != http.StatusOK || !strings.Contains(body, `<a href="/vhosts/v00001">shop.<wbr>example.<wbr>com</a>`) ||
		!strings.Contains(body, `<td class="wide-only"><span class="muted">–</span></td>`) {
		t.Errorf("with backups unreadable, owner page = %d:\n%s", resp.Code, body)
	}
}

// backupItems is backup.summary for v00001, backed up by nightly, and v00002, whose newest
// backup failed and which no plan covers.
func backupItems() []ops.BackupItemView {
	done := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)
	return []ops.BackupItemView{
		{VhostID: "v00001", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: "ok", Plan: "nightly", FinishedAt: done}, LastOK: done},
		{VhostID: "v00002", Plans: []string{}, Last: &ops.BackupRecordView{Result: "failed", FinishedAt: done, Error: "disk full"}},
	}
}

func TestVhostsListShowsBackups(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) { return backupItems(), nil })
	body := b.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{
		`<th class="wide-only">Backups</th>`, `<span class="badge active" title="Backed up 2026-12-05 03:00 UTC; plans: nightly">nightly</span>`,
		`<span class="narrow-only"><br><span class="badge failed" title="Failed 2026-12-05 03:00 UTC: disk full">backup failed</span> <span class="badge warn">no plan</span></span>`,
		`<span class="badge active" title="Backed up 2026-12-05 03:00 UTC; plans: nightly">backup ok</span>`,
		`<tr class="problem">`, `<span class="badge failed" title="Failed 2026-12-05 03:00 UTC: disk full">failed</span>`, `<span class="badge warn">no plan</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhosts list lacks %q", want)
		}
	}
	if strings.Contains(body, `<span class="wide-only">2026-12-05 03:00 UTC</span>`) || strings.Contains(body, "by nightly") {
		t.Error("the backup time or plan is shown beside its pill instead of in it and on hover")
	}
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		done := time.Date(2026, 12, 6, 9, 30, 0, 0, time.UTC)
		return []ops.BackupItemView{{VhostID: "v00001", Plans: []string{}, Last: &ops.BackupRecordView{Result: "ok", FinishedAt: done}, LastOK: done}}, nil
	})
	wantBody(t, b.do("GET", "/vhosts", nil).Body.String(),
		`<span class="badge active" title="Backed up 2026-12-06 09:30 UTC">manual</span><br><span class="badge warn">no plan</span>`)

	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		start := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
		return []ops.BackupItemView{
			{VhostID: "v00001", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: "running", Plan: "nightly", StartedAt: start}},
			{VhostID: "v00002", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: "running", StartedAt: start}},
		}, nil
	})
	wantBody(t, b.do("GET", "/vhosts", nil).Body.String(),
		`<span class="badge active" title="Started 2026-12-18 03:00 UTC by nightly; plans: nightly">running</span>`,
		`<span class="badge active" title="Started 2026-12-18 03:00 UTC by nightly; plans: nightly">backing up</span>`,
		`<span class="badge active" title="Started 2026-12-18 03:00 UTC by hand; plans: nightly">running</span>`)
}

func TestOwnerPageHasBreadcrumbsAndAPageHead(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	body := b.do("GET", "/admin/owners/3", nil).Body.String()
	for _, want := range []string{
		`<nav class="crumbs" aria-label="Breadcrumb"><a href="/admin/owners">Owners</a> <span aria-current="page">Acme Ltd</span></nav>`,
		`<div class="page-head">`, `<h1>Acme Ltd</h1>`, `<div class="actions"><form method="post" action="/admin/owners/3/impersonate"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("owner page lacks %q", want)
		}
	}
}

func TestNewVhostPageHasBreadcrumbs(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerView{ID: 3}, nil })
	b := h.browser()
	b.login("alice", ownerPassword)
	want := `<nav class="crumbs" aria-label="Breadcrumb"><a href="/vhosts">Vhosts</a> <span aria-current="page">New vhost</span></nav>`
	if body := b.do("GET", "/vhosts/new", nil).Body.String(); !strings.Contains(body, want) {
		t.Errorf("new vhost page lacks breadcrumbs:\n%s", body)
	}
}

func TestNewVhostDefaultsToNewestPHP(t *testing.T) {
	retireBy(t, "2026-11-30")
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.2", "8.4", "8.3"}, nil })
	limits := ops.LimitsView{}
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Limits: limits}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	want := `<select name="php"><option>8.2</option><option>8.3</option><option selected>8.4</option></select>`
	if body := b.do("GET", "/vhosts/new", nil).Body.String(); !strings.Contains(body, want) {
		t.Errorf("new vhost form lacks %q", want)
	}

	limits.PHPVersions = []string{"8.2", "8.3"}
	want = `<select name="php"><option>8.2</option><option selected>8.3</option></select>`
	if body := b.do("GET", "/vhosts/new", nil).Body.String(); !strings.Contains(body, want) {
		t.Errorf("with the owner limited to 8.2 and 8.3, the form lacks %q", want)
	}

	limits.PHPVersions = []string{"8.5"}
	body := b.do("GET", "/vhosts/new", nil).Body.String()
	if !strings.Contains(body, `<select name="php"></select>`) || !strings.Contains(body, "No PHP version is available to your account") {
		t.Errorf("with no allowed version installed, the form should say so:\n%s", body)
	}
}

func TestScriptAsksBeforeConfirmedSubmits(t *testing.T) {
	h := newHarness(t)
	if body := h.browser().do("GET", "/static/app.js", nil).Body.String(); !strings.Contains(body, `"data-confirm"`) || !strings.Contains(body, "window.confirm") || !strings.Contains(body, "ev.submitter") {
		t.Error("app.js does not ask before submitting a form with data-confirm")
	}
}

func TestStatusPageShowsVhostHealth(t *testing.T) {
	h, b := adminOverviewHarness(t)
	valid := time.Date(2027, 2, 15, 10, 0, 0, 0, time.UTC)
	soon := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitInactive,
				Cert: ops.CertStatus{Source: "acme", NotAfter: &valid}},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "suspended",
				Cert: ops.CertStatus{Source: "acme", Error: "urn:ietf:params:acme:error:dns"}},
			{ID: "v00003", OwnerID: 3, Primary: "soon.example.com", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitActive,
				Cert: ops.CertStatus{Source: "acme", NotAfter: &soon}},
			{ID: "v00004", OwnerID: 3, Primary: "new.example.com", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitActive,
				Cert: ops.CertStatus{Source: "acme"}},
		}, nil
	})
	body := b.do("GET", "/admin/status", nil).Body.String()
	for _, want := range []string{
		`<span class="tile-label">Problems</span><span class="tile-value">3</span>`,
		`<a class="badge active" href="/vhosts/v00001/cert" title="Certificate status and log">valid until 2027-02-15</a>`,
		`<a class="badge warn" href="/vhosts/v00003/cert" title="Certificate status and log">expires 2026-11-25</a>`,
		`<a class="badge failed" href="/vhosts/v00002/cert" title="Certificate status and log">error</a> <span class="muted">urn:ietf:params:acme:error:dns</span>`,
		`<a class="badge" href="/vhosts/v00004/cert" title="Certificate status and log">pending</a>`,
		`<span class="badge active">running</span>`, `<span class="badge failed">stopped</span>`,
		`<a href="/admin/owners/4">Blue Fox</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
}

func TestCertPillTellsExpiredFromExpiring(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	past, soon := now.Add(-time.Hour), now.Add(3*24*time.Hour)
	for _, c := range []struct {
		notAfter     time.Time
		label, class string
	}{{past, "expired 2026-11-17", "failed"}, {soon, "expires 2026-11-20", "warn"}} {
		label, class, problem := certPill(ops.CertStatus{Source: "acme", NotAfter: &c.notAfter}, now)
		if label != c.label || class != c.class || !problem {
			t.Errorf("certPill(%v) = %q %q %v", c.notAfter, label, class, problem)
		}
	}
}

func TestStatusPageWithoutHealth(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/admin/status", nil).Body.String()
	if !strings.Contains(body, "The agent could not report vhost health.") || strings.Contains(body, ">Problems<") {
		t.Errorf("status page without health:\n%s", body)
	}
}

func TestHealthRowLabelsAnUploadedCertificate(t *testing.T) {
	until := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	row := healthRow(ops.VhostHealth{Cert: ops.CertStatus{Source: "upload", NotAfter: &until}}, nil, time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))
	if row.CertLabel != "uploaded, valid until 2027-06-01" || row.CertClass != "active" || row.Problem {
		t.Errorf("row = %+v", row)
	}
}

// The domain opens the vhost's page whether or not admin actions are unlocked; acting as the
// owner is the row's Manage button.
func TestAdminVhostsListDomainsOpenTheVhost(t *testing.T) {
	h, b := adminOverviewHarness(t)
	const want = `<a href="/vhosts/v00001">shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`
	if body := b.do("GET", "/vhosts", nil).Body.String(); !strings.Contains(body, want) {
		t.Errorf("admin vhosts list lacks %q", want)
	}
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	if body := b.do("GET", "/vhosts", nil).Body.String(); !strings.Contains(body, want) {
		t.Errorf("locked admin vhosts list lacks %q", want)
	}
}

func TestVhostPageShowsHowToConnectToEachDatabase(t *testing.T) {
	body := vhostPage(t)
	for _, want := range []string{
		`<td><code title="DSN: mysql:unix_socket=/var/lib/mysql/mysql.sock;dbname=v00006_shop">v00006_shop</code></td>`,
		`user <code>v00006</code>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"MyISAM", "utf8mb3"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("vhost page mentions %s tables it does not have", unwanted)
		}
	}
}

func TestNewPasswordPageKeepsTheConnectionDetails(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("dbuser.password.reset", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBCredentials{User: "v00006", Password: "s3cret-once"}, nil
	})
	body := b.do("POST", "/vhosts/v00006/dbpassword", url.Values{}).Body.String()
	if got := shownPassword(t, body, "v00006"); got != "s3cret-once" {
		t.Errorf("shown password %q", got)
	}
	for _, want := range []string{"s3cret-once", "sftp v00006@panel.example.com", "mysql:unix_socket=/var/lib/mysql/mysql.sock;dbname=v00006_shop"} {
		if !strings.Contains(body, want) {
			t.Errorf("new password page lacks %q", want)
		}
	}
}

func TestVhostListsShowTheDomainBeforeTheID(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active"}}, nil
	})
	h.user("alice", store.RoleOwner, 3)
	owner := h.browser()
	owner.login("alice", ownerPassword)
	for _, tc := range []struct {
		b    *browser
		path string
		want string
	}{
		{admin, "/vhosts", `shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`},
		{admin, "/admin/owners/3", `shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`},
		{admin, "/admin/status", `<a href="/vhosts/v00001">shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`},
		{owner, "/vhosts", `shop.<wbr>example.<wbr>com</a> <code class="muted id">v00001</code>`},
	} {
		if body := tc.b.do("GET", tc.path, nil).Body.String(); !strings.Contains(body, tc.want) {
			t.Errorf("%s lacks %q", tc.path, tc.want)
		}
	}
}

func TestVhostPageOffersPHPToCopy(t *testing.T) {
	body := vhostPage(t)
	php := `$db = new PDO(&#39;mysql:unix_socket=&#39; . getenv(&#39;DB_SOCKET&#39;) . &#39;;dbname=v00006_shop&#39;, getenv(&#39;DB_USER&#39;));`
	for _, want := range []string{
		`<button type="button" class="secondary small" data-copy="` + php + `" hidden>Copy PHP</button>`,
		`<pre class="wrap"><code>` + php + `</code></pre>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
}

func TestScriptCopiesToTheClipboard(t *testing.T) {
	h := newHarness(t)
	body := h.browser().do("GET", "/static/app.js", nil).Body.String()
	for _, want := range []string{"data-copy", "navigator.clipboard.writeText"} {
		if !strings.Contains(body, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

func TestAdminDashboardVhostTilesLink(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile" href="/vhosts"><span class="tile-label">All</span>`,
		`<a class="tile" href="/vhosts?status=active"><span class="tile-label">Active</span>`,
		`<a class="tile" href="/vhosts?status=suspended"><span class="tile-label">Suspended or disabled</span>`,
		`<a class="tile" href="/vhosts?status=other"><span class="tile-label">Creating, deleting or failed</span>`)
}

func TestVhostsListActionsForOwners(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, Status: "active", Primary: "shop.example.com"},
			{ID: "v00002", OwnerID: 3, Status: "suspended", SuspendedBy: "owner", Primary: "blog.example.com"},
			{ID: "v00003", OwnerID: 3, Status: "suspended", SuspendedBy: "admin", Primary: "old.example.com"},
		}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/vhosts?status=suspended", nil).Body.String()
	for _, want := range []string{
		`action="/vhosts/v00002/enable"`,
		`<span class="badge suspended">disabled</span>`,
		`<input type="hidden" name="next" value="/vhosts?status=suspended">`,
		`action="/vhosts/v00003/delete" class="inline" data-confirm="Delete old.example.com with its files and databases? Type old.example.com to confirm." data-confirm-typed="old.example.com"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhosts list lacks %q", want)
		}
	}
	for _, unwanted := range []string{`action="/vhosts/v00003/enable"`, `/admin/vhosts/`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("vhosts list offers %q to an owner", unwanted)
		}
	}
	if body := b.do("GET", "/vhosts", nil).Body.String(); !strings.Contains(body, `action="/vhosts/v00001/disable"`) {
		t.Error("an active vhost has no Disable button")
	}

	var asked string
	h.agent.on("vhost.disable", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		asked = string(raw)
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})
	for next, want := range map[string]string{"/vhosts?status=active": "%2Fvhosts%3Fstatus%3Dactive", "//evil.example": "%2F", "": "%2Fvhosts%2Fv00001"} {
		rec := b.do("POST", "/vhosts/v00001/disable", url.Values{"next": {next}})
		if got := rec.Header().Get("Location"); got != "/jobs/0123456789abcdef0123456789abcdef?next="+want {
			t.Errorf("disable with next %q went to %q", next, got)
		}
	}
	if asked != `{"vhost_id":"v00001"}` {
		t.Errorf("asked the agent for %s", asked)
	}
}

func TestVhostsListActionsForAdmins(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	body := admin.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{
		`action="/admin/vhosts/v00001/suspend"`, `action="/admin/vhosts/v00002/resume"`,
		`action="/admin/owners/3/impersonate" class="inline">`,
		`<input type="hidden" name="next" value="/vhosts/v00001"><button type="submit" class="secondary small">Manage</button>`,
		`data-confirm="Delete shop.example.com with its files and databases? Its owner is notified. Type shop.example.com to confirm." data-confirm-typed="shop.example.com"`,
		`action="/vhosts/v00002/delete"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhosts list lacks %q for an admin", want)
		}
	}
	if strings.Contains(body, `/disable"`) {
		t.Error("an admin not acting as an owner is offered Disable instead of Suspend")
	}

	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	body = admin.do("GET", "/vhosts", nil).Body.String()
	if strings.Contains(body, "/admin/vhosts/") || strings.Contains(body, "/impersonate") || !strings.Contains(body, "Unlock admin actions on the") {
		t.Error("a locked admin is offered admin actions, or not told to unlock")
	}
	if !strings.Contains(body, `action="/vhosts/v00001/delete"`) {
		t.Error("a locked admin lost Delete, which needs a fresh sign-in rather than the admin window")
	}
}

func TestVhostListsHaveTheRowActions(t *testing.T) {
	_, admin := adminOverviewHarness(t)
	body := admin.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{
		`action="/admin/vhosts/v00001/suspend"`, `action="/admin/vhosts/v00002/resume"`,
		`data-confirm-typed="shop.example.com"`, `data-confirm-typed="blog.example.org"`,
		`<input type="hidden" name="next" value="/vhosts">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("admin vhosts list lacks %q", want)
		}
	}

	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, Status: "active", Primary: "shop.example.com"},
			{ID: "v00002", OwnerID: 3, Status: "suspended", SuspendedBy: "owner", Primary: "blog.example.com"},
		}, nil
	})
	owner := h.browser()
	owner.login("alice", ownerPassword)
	body = owner.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{
		`action="/vhosts/v00001/disable"`, `action="/vhosts/v00002/enable"`,
		`<span class="badge suspended">disabled</span>`,
		`data-confirm="Delete blog.example.com with its files and databases? Type blog.example.com to confirm."`,
		`<input type="hidden" name="next" value="/vhosts">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("owner vhosts list lacks %q", want)
		}
	}
	if strings.Contains(body, "/admin/vhosts/") {
		t.Error("the owner vhosts list offers admin actions")
	}
}

func TestFinishedJobContinuesWithAButton(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("job.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return agent.JobView{ID: "0123456789abcdef0123456789abcdef", Op: "db.export", Status: state.JobFailed,
			Error: &api.Error{Code: api.CodeInvalidArgument, Message: "exporting failed"}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/jobs/0123456789abcdef0123456789abcdef?next=/vhosts/v00006", nil).Body.String()
	if !strings.Contains(body, `<a class="button" href="/vhosts/v00006">Continue</a>`) {
		t.Errorf("finished job page lacks a Continue button:\n%s", body)
	}
}

func TestJobDoneBeforeItsPageLoadsGoesBack(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("job.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return agent.JobView{ID: "0123456789abcdef0123456789abcdef", Op: "owner.library.enable", Status: state.JobSucceeded}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	wantRedirect(t, b.do("GET", "/jobs/0123456789abcdef0123456789abcdef?next=/sftp", nil), "/sftp?flash=Done.")
}

func TestVhostsPageFiltersByStatus(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/vhosts?status=suspended", nil).Body.String()
	if !strings.Contains(body, "blog.example.org") || strings.Contains(body, "shop.example.com") {
		t.Errorf("suspended filter shows the wrong vhosts:\n%s", body)
	}
	wantBody(t, body, `<option value="suspended" selected>Suspended or disabled</option>`, `<a class="button secondary" href="/vhosts">Clear</a>`,
		"1 vhost matches.")
	body = b.do("GET", "/vhosts?status=bogus", nil).Body.String()
	if !strings.Contains(body, "blog.example.org") || !strings.Contains(body, "shop.example.com") || strings.Contains(body, ">Clear</a>") {
		t.Error("an unknown status filters the list")
	}
}

func TestVhostsPageFindsAndShowsOwners(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com", Aliases: []string{"www.shop.example.com"}},
			{ID: "v00002", OwnerID: 4, PHPVersion: "8.2", Status: "suspended", Primary: "blog.example.org"},
			{ID: "v00003", OwnerID: 4, Status: "active", Primary: "old.example.net", Redirect: &ops.RedirectView{URL: "https://new.example.com/", Code: 302}},
			{ID: "v00004", OwnerID: 3, PHPVersion: "8.3", Status: "failed", Primary: "xn--caf-dma.example"},
		}, nil
	})
	find := func(query string) []string {
		t.Helper()
		body := b.do("GET", "/vhosts?"+query, nil).Body.String()
		var got []string
		for _, id := range []string{"v00001", "v00002", "v00003", "v00004"} {
			if strings.Contains(body, `<a href="/vhosts/`+id+`">`) {
				got = append(got, id)
			}
		}
		return got
	}
	for query, want := range map[string][]string{
		"":                      {"v00001", "v00002", "v00003", "v00004"},
		"q=WWW.SHOP":            {"v00001"},
		"q=v00002":              {"v00002"},
		"q=new.example":         {"v00003"},
		"q=blue+fox":            {"v00002", "v00003"},
		"q=café":                {"v00004"},
		"owner=4":               {"v00002", "v00003"},
		"owner=4&status=active": {"v00003"},
		"status=other":          {"v00004"},
		"owner=99":              {"v00001", "v00002", "v00003", "v00004"},
		"q=nothing-here":        nil,
	} {
		if got := find(query); !slices.Equal(got, want) {
			t.Errorf("%q finds %q, want %q", query, got, want)
		}
	}
	body := b.do("GET", "/vhosts?owner=4", nil).Body.String()
	wantBody(t, body, `<form method="get" action="/vhosts" class="grid list-filter" role="search" data-filter>`,
		`<input type="search" name="q" value="" maxlength="200" autocomplete="off"`, `<th class="wide-only">Owner</th>`, `<td class="wide-only"><a href="/admin/owners/4">Blue Fox</a></td>`,
		`<option value="4" selected>Blue Fox</option>`, `<option value="3">Acme Ltd</option>`,
		`<input type="hidden" name="next" value="/vhosts?owner=4">`)
	if body := b.do("GET", "/vhosts?q=nothing-here", nil).Body.String(); !strings.Contains(body, "No vhosts match.") {
		t.Error("an empty search does not say nothing matched")
	}
}

func TestVhostsPagePages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		var list []ops.VhostView
		for i := 1; i <= 120; i++ {
			list = append(list, ops.VhostView{ID: fmt.Sprintf("v%05d", i), OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: fmt.Sprintf("site%d.example.com", i)})
		}
		return list, nil
	})
	body := b.do("GET", "/vhosts?status=active&page=3", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00101">`) || strings.Contains(body, `<a href="/vhosts/v00100">`) || !strings.Contains(body, `<a href="/vhosts/v00120">`) {
		t.Error("page 3 does not hold vhosts 101 to 120")
	}
	wantBody(t, body, `value="3" aria-label="Page number"> of 3</label>`, `<span class="muted">120 vhosts</span>`,
		`<a class="step" href="/vhosts?page=2&amp;status=active" rel="prev" title="Previous">`,
		`<input type="hidden" name="status" value="active">`, `<input type="hidden" name="next" value="/vhosts?page=3&amp;status=active">`)
}

func TestOwnerVhostsPageHasNoOwnerFilter(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"}}, nil
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	if strings.Contains(body, `name="owner"`) || strings.Contains(body, `<th class="wide-only">Owner</th>`) || !strings.Contains(body, `<input type="search" name="q"`) {
		t.Errorf("an owner's vhost list:\n%s", body)
	}
}

func TestStatusPageAsksForMariaDBUpgrade(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerView{Product: "MariaDB", Version: "10.11.10"}, nil
	})
	needed := false
	h.agent.on("db.server.check", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerCheck{UpgradeNeeded: needed}, nil
	})
	const hint = "Run <code>mariadb-upgrade</code> as root on the server"
	if body := admin.do("GET", "/admin/status", nil).Body.String(); strings.Contains(body, hint) {
		t.Error("the status page asks for mariadb-upgrade when it is not needed")
	}
	needed = true
	body := admin.do("GET", "/admin/status", nil).Body.String()
	for _, want := range []string{hint, `10.11.10 <span class="badge suspended">upgrade needed</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
}

func TestPagesShowTheMariaDBVersion(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerView{Product: "MariaDB", Version: "10.11.10"}, nil
	})
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); !strings.Contains(body, `<h2 class="with-badge">Databases <span class="badge server">MariaDB 10.11.10</span></h2>`) {
		t.Error("vhost page does not show the MariaDB version")
	}

	h2, admin := adminOverviewHarness(t)
	h2.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerView{Product: "MariaDB", Version: "10.11.10"}, nil
	})
	if body := admin.do("GET", "/admin/status", nil).Body.String(); !strings.Contains(body, `<a class="tile" href="/admin/database"><span class="tile-label">MariaDB</span><span class="tile-text">10.11.10</span></a>`) {
		t.Error("status page does not link the MariaDB version to the database page")
	}
	h2.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "reading the MariaDB version failed")
	})
	if body := admin.do("GET", "/admin/status", nil).Body.String(); !strings.Contains(body, `<a class="tile" href="/admin/database"><span class="tile-label">MariaDB</span><span class="tile-text"><span class="badge failed">not answering</span></span></a>`) {
		t.Error("status page hides the database link when MariaDB does not answer")
	}
}

func TestVhostPageImportsAndExportsDatabases(t *testing.T) {
	h, b := vhostBrowser(t)
	lastExport := h.now.Add(-time.Hour)
	h.agent.on("db.dumps.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DumpFile{{Name: "shop.sql.gz", Size: 3 << 20, ModTime: h.now},
			{Name: "v00006_shop-20261128-101500.sql.gz", Size: 1 << 20, ModTime: lastExport},
			{Name: "v00006_shop-20261101-090000.sql.gz", Size: 1 << 20, ModTime: lastExport.Add(-48 * time.Hour)}}, nil
	})
	h.agent.on("dbuser.connections", func(*api.Actor, string, json.RawMessage) (any, error) {
		return map[string]ops.Connections{"v00006": {Open: 1, Limit: 20}, "v00006_report": {Open: 5, Limit: 5}}, nil
	})
	h.agent.on("db.info", func(*api.Actor, string, json.RawMessage) (any, error) {
		return map[string]ops.DatabaseInfo{"v00006_shop": {SizeBytes: 48 << 10, Tables: 12, Collation: "utf8mb4_unicode_ci", MyISAM: 2, UTF8MB3: 1}}, nil
	})
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{
		`action="/vhosts/v00006/databases/shop/export"`,
		`<h3>Import and export</h3>`,
		`over SFTP into <code>shop.example.com/dumps/</code>`,
		`<li><code>shop.sql.gz</code> <span class="muted">3.0 MB`,
		`action="/vhosts/v00006/dumps/delete" class="inline" data-confirm="Delete shop.sql.gz? It cannot be recovered."`,
		`<input type="hidden" name="file" value="shop.sql.gz">`,
		`action="/vhosts/v00006/dumps/download" class="inline">`,
		`action="/vhosts/v00006/databases/import" class="inline" data-confirm="Import this dump?`,
		`<option>shop.sql.gz</option>`,
		`<option value="shop">v00006_shop</option>`,
		`<td class="nowrap">48 KB</td><td class="wider-only">12</td><td class="wider-only">utf8mb4_unicode_ci</td>`,
		`<td class="wide-only nowrap"><span title="` + lastExport.UTC().Format("2006-01-02 15:04 UTC") + `">` + lastExport.UTC().Format("2006-01-02") + `</span></td>`,
		`<input type="checkbox" name="replace" checked> Replace`,
		`v00006_shop</code> <span class="badge warn" title="2 MyISAM tables">MyISAM</span> <span class="badge" title="1 table in utf8mb3">utf8mb3</span></td>`,
		`<p class="muted">Databases marked utf8mb3`,
		`<p class="banner">Databases marked MyISAM`,
		`user <code>v00006</code> (<span class="muted nowrap">1 of 20 connections</span>), with no password`,
		`<span class="badge">read</span> <span class="muted nowrap">5 of 5 connections</span> <span class="badge warn">at limit</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}

	var imported ops.DBImportArgs
	var exported ops.DBArgs
	var deleted ops.DumpArgs
	h.agent.on("db.dumps.delete", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return nil, json.Unmarshal(raw, &deleted)
	})
	if rec := b.do("POST", "/vhosts/v00006/dumps/delete", url.Values{"file": {"shop.sql.gz"}}); rec.Code != http.StatusSeeOther || deleted != (ops.DumpArgs{VhostID: "v00006", File: "shop.sql.gz"}) {
		t.Errorf("deleting a dump = %d, asked the agent to delete %+v", rec.Code, deleted)
	}
	h.agent.on("db.import", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, json.Unmarshal(raw, &imported)
	})
	h.agent.on("db.export", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, json.Unmarshal(raw, &exported)
	})
	for _, post := range []struct {
		path string
		form url.Values
	}{
		{"/vhosts/v00006/databases/import", url.Values{"file": {"shop.sql.gz"}, "database": {"shop"}, "replace": {"on"}}},
		{"/vhosts/v00006/databases/shop/export", url.Values{}},
	} {
		if rec := b.do("POST", post.path, post.form); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/jobs/") {
			t.Errorf("POST %s = %d %q", post.path, rec.Code, rec.Header().Get("Location"))
		}
	}
	if imported != (ops.DBImportArgs{VhostID: "v00006", Suffix: "shop", File: "shop.sql.gz", Replace: true}) || exported != (ops.DBArgs{VhostID: "v00006", Suffix: "shop"}) {
		t.Errorf("asked the agent to import %+v and export %+v", imported, exported)
	}
}

func TestVhostLogsPage(t *testing.T) {
	h, b := vhostBrowser(t)
	var asked ops.VhostLogArgs
	h.agent.on("vhost.log.tail", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		if err := json.Unmarshal(raw, &asked); err != nil {
			return nil, err
		}
		return ops.VhostLog{Lines: []string{`[error] <script>alert(1)</script>`, "PHP Warning: x"}, Truncated: true}, nil
	})
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); !strings.Contains(body, `<a class="button secondary" href="/vhosts/v00006/logs">Logs</a>`) {
		t.Error("vhost page does not link to its logs")
	}
	body := b.do("GET", "/vhosts/v00006/logs?log=php&lines=500", nil).Body.String()
	if asked != (ops.VhostLogArgs{VhostID: "v00006", Log: "php", Lines: 500}) {
		t.Errorf("asked the agent for %+v", asked)
	}
	for _, want := range []string{
		`<a href="/vhosts">Vhosts</a> <a href="/vhosts/v00006">shop.example.com</a> <span aria-current="page">Logs</span>`,
		`<a href="/vhosts/v00006/logs?log=php&amp;lines=500" aria-current="page">PHP errors</a>`,
		`&lt;script&gt;alert(1)&lt;/script&gt;`,
		"Showing the last 2 lines.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("logs page lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Error("a log line reached the page unescaped")
	}

	b.do("GET", "/vhosts/v00006/logs?log=bogus&lines=7", nil)
	if asked.Log != "error" || asked.Lines != 200 {
		t.Errorf("unknown values were passed on: %+v", asked)
	}
}

func TestVhostPHPSettingsForm(t *testing.T) {
	detail := func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			PHP: ops.PHPSettingsView{MemoryLimitMB: 256, UploadMaxMB: 32, MaxExecutionS: 60, MemoryCapMB: 2048}}, nil
	}
	var asked ops.VhostPHPSettingsArgs
	settings := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		if err := json.Unmarshal(raw, &asked); err != nil {
			return nil, err
		}
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	}

	// An owner sees the limits and can still switch PHP, but not change the limits.
	h, b := vhostBrowser(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.php.settings", settings)
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `action="/vhosts/v00006/php"`,
		`<tr><th>Memory limit</th><td>256 MB</td></tr>`, `<tr><th>Upload size</th><td>32 MB</td></tr>`, `<tr><th>Max execution time</th><td>60 s</td></tr>`,
		"Only an admin changes these.")
	if strings.Contains(body, `action="/vhosts/v00006/php/settings"`) {
		t.Error("an owner is offered the PHP limits form")
	}
	wantRedirect(t, b.do("POST", "/vhosts/v00006/php/settings", url.Values{"memory_limit_mb": {"512"}, "upload_max_mb": {"64"}, "max_execution_s": {"120"}}), "/vhosts/v00006?error=")
	if asked != (ops.VhostPHPSettingsArgs{}) {
		t.Errorf("an owner's change reached the agent: %+v", asked)
	}

	// An admin acting as no owner gets the form.
	h, admin := adminOverviewHarness(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("vhost.php.settings", settings)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	body = admin.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `action="/vhosts/v00006/php/settings"`,
		`<input name="memory_limit_mb" type="number" min="32" max="2048" value="256" required>`,
		`<input name="upload_max_mb" type="number" min="1" max="512" value="32" required>`,
		`<input name="max_execution_s" type="number" min="1" max="300" value="60" required>`)
	rec := admin.do("POST", "/vhosts/v00006/php/settings", url.Values{"memory_limit_mb": {"512"}, "upload_max_mb": {"64"}, "max_execution_s": {"120"}})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/jobs/") {
		t.Errorf("POST = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if asked != (ops.VhostPHPSettingsArgs{VhostID: "v00006", MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120}) {
		t.Errorf("asked the agent for %+v", asked)
	}
}

func TestVhostPageSwitchesBackToLetsEncrypt(t *testing.T) {
	h, b := vhostBrowser(t)
	detail := func(source string) func(*api.Actor, string, json.RawMessage) (any, error) {
		return func(*api.Actor, string, json.RawMessage) (any, error) {
			return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
				Cert: ops.CertStatus{Source: state.CertSource(source)}}, nil
		}
	}
	const form = `action="/vhosts/v00006/cert/acme"`
	h.agent.on("vhost.get", detail("acme"))
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); strings.Contains(body, form) {
		t.Error("a vhost already on Let's Encrypt offers to switch to it")
	}
	h.agent.on("vhost.get", detail("upload"))
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	if !strings.Contains(body, form) || !strings.Contains(body, `data-confirm="Switch shop.example.com to Let's Encrypt?`) {
		t.Errorf("an uploaded certificate has no way back to Let's Encrypt:\n%s", body)
	}

	var asked ops.VhostIDArgs
	h.agent.on("cert.acme", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		if err := json.Unmarshal(raw, &asked); err != nil {
			return nil, err
		}
		return ops.CertStatus{Source: state.CertACME}, nil
	})
	rec := b.do("POST", "/vhosts/v00006/cert/acme", url.Values{})
	if rec.Code != http.StatusSeeOther || asked.VhostID != "v00006" {
		t.Errorf("POST = %d, asked for %+v", rec.Code, asked)
	}
}

func TestOwnerDisablesAndEnablesFromTheVhostPage(t *testing.T) {
	h, b := vhostBrowser(t)
	page := func(status, by string) string {
		h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
			return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: state.VhostStatus(status),
				SuspendedBy: by, Primary: "shop.example.com"}}, nil
		})
		return b.do("GET", "/vhosts/v00006", nil).Body.String()
	}
	if body := page("active", ""); !strings.Contains(body, `action="/vhosts/v00006/disable" class="inline" data-confirm="Disable shop.example.com?`) {
		t.Error("an active vhost offers no Disable")
	}
	body := page("suspended", "owner")
	if !strings.Contains(body, `action="/vhosts/v00006/enable"`) || !strings.Contains(body, `<span class="badge suspended">disabled</span>`) {
		t.Error("a vhost its owner disabled offers no Enable or is not shown as disabled")
	}
	body = page("suspended", "admin")
	if strings.Contains(body, "/vhosts/v00006/enable") || !strings.Contains(body, "Suspended by an admin.") {
		t.Error("an admin suspension offers the owner an Enable")
	}

	var called []string
	for _, op := range []string{"vhost.disable", "vhost.enable"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			called = append(called, op+" "+string(raw))
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, path := range []string{"/vhosts/v00006/disable", "/vhosts/v00006/enable"} {
		if rec := b.do("POST", path, url.Values{}); rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s = %d", path, rec.Code)
		}
	}
	if !slices.Equal(called, []string{`vhost.disable {"vhost_id":"v00006"}`, `vhost.enable {"vhost_id":"v00006"}`}) {
		t.Errorf("agent calls = %q", called)
	}
}

func TestAdminVhostsListSuspendsAndResumesVhosts(t *testing.T) {
	h, b := adminOverviewHarness(t)
	body := b.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{
		`action="/admin/vhosts/v00001/suspend" class="inline" data-confirm="Suspend shop.example.com?`,
		`action="/admin/vhosts/v00002/resume" class="inline"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("admin vhosts list lacks %q", want)
		}
	}
	if strings.Contains(body, "/admin/vhosts/v00001/resume") || strings.Contains(body, "/admin/vhosts/v00002/suspend") {
		t.Error("a vhost offers the action matching the state it is already in")
	}

	var called []string
	for _, op := range []string{"vhost.suspend", "vhost.resume"} {
		h.agent.on(op, func(actor *api.Actor, _ string, raw json.RawMessage) (any, error) {
			var args ops.VhostIDArgs
			if err := json.Unmarshal(raw, &args); err != nil {
				return nil, err
			}
			called = append(called, op+" "+args.VhostID+" "+string(actor.Role))
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, path := range []string{"/admin/vhosts/v00001/suspend", "/admin/vhosts/v00002/resume"} {
		if rec := b.do("POST", path, url.Values{}); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/jobs/") {
			t.Errorf("POST %s = %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	if !slices.Equal(called, []string{"vhost.suspend v00001 admin", "vhost.resume v00002 admin"}) {
		t.Errorf("agent calls = %q", called)
	}
}

func TestAdminResetsAnOwnerUsersPassword(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	bob := h.user("bob", store.RoleOwner, 4)
	owner := h.browser()
	owner.login("alice", ownerPassword)

	page := admin.do("GET", "/admin/owners/3", nil).Body.String()
	want := fmt.Sprintf(`action="/admin/owners/3/users/%d/password" class="inline" data-confirm="Reset the password of alice?`, alice.ID)
	if !strings.Contains(page, want) {
		t.Errorf("owner page lacks %q", want)
	}

	body := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", alice.ID), url.Values{}).Body.String()
	m := []string{"", shownPassword(t, body, "alice")}
	got, err := h.store.GetUser(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := auth.VerifyPassword(m[1], got.PasswordHash); !ok {
		t.Error("the shown password does not match the stored hash")
	}
	if ok, _, _ := auth.VerifyPassword(ownerPassword, got.PasswordHash); ok {
		t.Error("the old password still works")
	}
	if se, err := h.store.GetSession(ctx, hashToken(owner.cookie)); err == nil {
		t.Errorf("alice's session survived the reset: %+v", se)
	}

	if rec := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", bob.ID), url.Values{}); rec.Code != http.StatusNotFound {
		t.Errorf("resetting another owner's user = %d", rec.Code)
	}

	// A stale step-up check needs the admin window, or the confirm page once it has closed.
	h.now = h.now.Add(stepUpWindow + time.Minute)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	if body := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", alice.ID), url.Values{}).Body.String(); !strings.Contains(body, `<form method="post" action="/reauth"`) {
		t.Error("a stale admin session with a closed window reset a password without the confirm page")
	}
}

func TestAdminResetsToAChosenPassword(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	path := fmt.Sprintf("/admin/owners/3/users/%d/password", alice.ID)

	if page := admin.do("GET", "/admin/owners/3", nil).Body.String(); !strings.Contains(page, `<input name="password" type="password" autocomplete="new-password" minlength="12"`) {
		t.Error("the reset form has no optional password field")
	}

	rec := admin.do("POST", path, url.Values{"password": {"short"}})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/owners/3?error=") {
		t.Errorf("a weak chosen password = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if got, _ := h.store.GetUser(ctx, alice.ID); got.PasswordHash != alice.PasswordHash || got.MustChangePassword {
		t.Error("a refused password changed the user")
	}

	const chosen = "Correct-Horse-7Battery"
	body := admin.do("POST", path, url.Values{"password": {chosen}, "request_reset": {"on"}}).Body.String()
	if strings.Contains(body, chosen) || !strings.Contains(body, "Password set for alice.") {
		t.Errorf("a chosen password was shown back or not confirmed:\n%s", body)
	}
	got, err := h.store.GetUser(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := auth.VerifyPassword(chosen, got.PasswordHash); !ok || !got.MustChangePassword {
		t.Errorf("chosen password works: %v, must change: %v", ok, got.MustChangePassword)
	}
}

func TestAdminChoosesWhetherToRequestANewPassword(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerCreated{OwnerID: 7}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)
	const box = `<input type="checkbox" name="request_reset" checked>`
	for _, path := range []string{"/admin/owners", "/admin/owners/3"} {
		if page := admin.do("GET", path, nil).Body.String(); !strings.Contains(page, box) {
			t.Errorf("%s lacks a ticked request-reset box", path)
		}
	}

	if err := h.store.SetMustChangePassword(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", alice.ID), url.Values{})
	if got, _ := h.store.GetUser(ctx, alice.ID); got.MustChangePassword {
		t.Error("a reset with the box unticked still asks for a new password")
	}
	generated := shownPassword(t, admin.do("POST", "/admin/owners", url.Values{"name": {"Carol Co"}, "username": {"carol"}}).Body.String(), "carol")
	carol, err := h.store.GetUserByName(ctx, "carol")
	if err != nil || carol.MustChangePassword {
		t.Errorf("a new owner with the box unticked = %+v, %v", carol, err)
	}
	if ok, _, _ := auth.VerifyPassword(generated, carol.PasswordHash); !ok {
		t.Error("the shown password is not carol's")
	}
}

func TestCreateOwnerWithAChosenPassword(t *testing.T) {
	ctx := context.Background()
	h, b := adminOverviewHarness(t)
	created := 0
	h.agent.on("owner.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		created++
		return ops.OwnerCreated{OwnerID: 7}, nil
	})
	if body := b.do("GET", "/admin/owners", nil).Body.String(); !strings.Contains(body, `<input name="password" type="password" autocomplete="new-password" minlength="12">`) {
		t.Error("the new owner form has no optional password field")
	}

	rec := b.do("POST", "/admin/owners", url.Values{"name": {"Carol Co"}, "username": {"carol"}, "password": {"short"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=") || created != 0 {
		t.Errorf("a weak chosen password = %d %q, owners created %d", rec.Code, rec.Header().Get("Location"), created)
	}

	const chosen = "Correct-Horse-7Battery"
	body := b.do("POST", "/admin/owners", url.Values{"name": {"Carol Co"}, "username": {"carol"}, "password": {chosen}}).Body.String()
	if strings.Contains(body, chosen) || !strings.Contains(body, "Owner created.") {
		t.Errorf("a chosen password was shown back or the owner not created:\n%s", body)
	}
	u, err := h.store.GetUserByName(ctx, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := auth.VerifyPassword(chosen, u.PasswordHash); !ok || u.OwnerID != 7 {
		t.Errorf("carol = %+v, chosen password works: %v", u, ok)
	}
}

func TestAdminSetPasswordMustBeChanged(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerCreated{OwnerID: 7}, nil
	})
	alice := h.user("alice", store.RoleOwner, 3)

	admin.do("POST", "/admin/owners", url.Values{"name": {"Carol Co"}, "username": {"carol"}, "password": {"Correct-Horse-7Battery"}, "request_reset": {"on"}})
	if carol, err := h.store.GetUserByName(ctx, "carol"); err != nil || !carol.MustChangePassword {
		t.Errorf("a new owner's chosen password need not be changed: %+v, %v", carol, err)
	}

	body := admin.do("POST", fmt.Sprintf("/admin/owners/3/users/%d/password", alice.ID), url.Values{"request_reset": {"on"}}).Body.String()
	m := []string{"", shownPassword(t, body, "alice")}
	b := h.browser()
	wantRedirect(t, b.login("alice", m[1]), "/dashboard")
	wantRedirect(t, b.do("GET", "/dashboard", nil), "/security")
	if page := b.do("GET", "/security", nil).Body.String(); !strings.Contains(page, "An admin set your password. Choose a new one to continue.") {
		t.Error("the security page does not say why")
	}

	const own = "Alice-Picked-This-9"
	wantRedirect(t, b.do("POST", "/security/password", url.Values{"current": {m[1]}, "new": {own}, "confirm": {own}}), "/security")
	if got, _ := h.store.GetUser(ctx, alice.ID); got.MustChangePassword {
		t.Error("changing the password did not clear the flag")
	}
	if rec := b.do("GET", "/dashboard", nil); rec.Code != http.StatusOK {
		t.Errorf("dashboard after the change = %d", rec.Code)
	}
}

func TestHumanSize(t *testing.T) {
	for b, want := range map[int64]string{0: "0 B", 512: "512 B", 48 << 10: "48 KB", 3<<20 + 400<<10: "3.4 MB", 1288 << 20: "1.3 GB"} {
		if got := humanSize(b); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", b, got, want)
		}
	}
}

func TestDownloadDump(t *testing.T) {
	h, b := vhostBrowser(t)
	path := filepath.Join(t.TempDir(), "shop.sql.gz")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	modTime := time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC)
	var asked ops.DumpArgs
	h.agent.onFile("db.dumps.open", func(raw json.RawMessage) (*os.File, any, error) {
		if err := json.Unmarshal(raw, &asked); err != nil {
			return nil, nil, err
		}
		if asked.File != "shop.sql.gz" {
			return nil, nil, api.Errorf(api.CodeNotFound, "dump %s not found", asked.File)
		}
		f, err := os.Open(path)
		return f, ops.DumpFile{Name: "shop.sql.gz", Size: 10, ModTime: modTime}, err
	})

	rec := b.do("POST", "/vhosts/v00006/dumps/download", url.Values{"file": {"shop.sql.gz"}})
	if rec.Code != http.StatusOK || rec.Body.String() != "0123456789" || asked != (ops.DumpArgs{VhostID: "v00006", File: "shop.sql.gz"}) {
		t.Fatalf("download = %d %q, asked for %+v", rec.Code, rec.Body.String(), asked)
	}
	for header, want := range map[string]string{
		"Content-Type":        "application/octet-stream",
		"Content-Disposition": `attachment; filename=shop.sql.gz`,
		"Cache-Control":       "no-store",
		"Content-Length":      "10",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	b.header = http.Header{"Range": {"bytes=4-"}}
	if rec := b.do("POST", "/vhosts/v00006/dumps/download", url.Values{"file": {"shop.sql.gz"}}); rec.Code != http.StatusPartialContent || rec.Body.String() != "456789" {
		t.Errorf("resuming at byte 4 = %d %q", rec.Code, rec.Body.String())
	}
	b.header = nil

	if rec := b.do("POST", "/vhosts/v00006/dumps/download", url.Values{"file": {"gone.sql"}}); rec.Code != http.StatusNotFound {
		t.Errorf("downloading a missing dump = %d", rec.Code)
	}
}

func retireBy(t *testing.T, day string) {
	t.Helper()
	d, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	before := validate.PHPClock
	validate.PHPClock = func() time.Time { return d }
	t.Cleanup(func() { validate.PHPClock = before })
}

func TestPHPPageShowsVersionsAndTheirVhosts(t *testing.T) {
	retireBy(t, "2027-01-01")
	h, admin := adminOverviewHarness(t)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.2", "8.3"}, nil })
	body := admin.do("GET", "/admin/php", nil).Body.String()
	var options strings.Builder
	for _, v := range validate.PHPVersions {
		label := v
		if v == "8.2" {
			label += " (retired)"
		}
		options.WriteString(`<option value="` + v + `">` + label + "</option>")
	}
	for _, want := range []string{
		`<select name="version">` + options.String() + `</select>`,
		`<td>8.2</td><td class="nowrap"><span class="badge failed">2026-12-31</span></td><td>1</td>`,
		`<td>8.3</td><td class="nowrap"><span class="badge active">2027-12-31</span></td><td>1</td>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PHP page lacks %q", want)
		}
	}

	retireBy(t, "2027-10-15")
	if body := admin.do("GET", "/admin/php", nil).Body.String(); !strings.Contains(body, `<span class="badge warn">2027-12-31</span>`) {
		t.Error("a version within 90 days of its end is not amber")
	}
}

func TestPHPSupport(t *testing.T) {
	retireBy(t, "2027-10-01")
	for v, want := range map[string]string{"8.2": "failed", "8.3": "active", "8.4": "active", "7.0": ""} {
		if got := phpSupport(v); got != want {
			t.Errorf("phpSupport(%s) = %q, want %q", v, got, want)
		}
	}
	retireBy(t, "2027-10-02")
	if got := phpSupport("8.3"); got != "warn" {
		t.Errorf("90 days before its end, phpSupport(8.3) = %q", got)
	}
}

func TestRetiredPHPIsOfferedOnlyToVhostsOnIt(t *testing.T) {
	retireBy(t, "2029-01-01")
	h, b := vhostBrowser(t)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4", "8.5"}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerView{ID: 3}, nil })
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{
		`<p class="banner">PHP 8.4 got its last security fixes on 2028-12-31 and is retired.`,
		`<select name="php"><option value="8.4" selected>8.4 (retired)</option><option>8.5</option></select>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}
	if body := b.do("GET", "/vhosts/new", nil).Body.String(); !strings.Contains(body, `<select name="php"><option selected>8.5</option></select>`) {
		t.Error("the new vhost form offers a retired version")
	}

	retireBy(t, "2026-11-30")
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); strings.Contains(body, "retired") {
		t.Error("the vhost page mentions retirement with nothing retired")
	}
}

func TestVhostPageFiles(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("files.archives.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DumpFile{{Name: "site.zip", Size: 5 << 20, ModTime: h.now}}, nil
	})
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{
		`<h2>Files</h2>`,
		`over SFTP into <code>shop.example.com/transfer/</code>`,
		`<li><code>site.zip</code> <span class="muted">5.0 MB`,
		`action="/vhosts/v00006/files/download" class="inline">`,
		`action="/vhosts/v00006/files/delete" class="inline" data-confirm="Delete site.zip? It cannot be recovered."`,
		`action="/vhosts/v00006/files/extract" class="inline"`,
		`<input name="target" value="public" required`,
		`<label class="check"><input type="checkbox" name="replace"> Replace</label>`,
		`<label class="check"><input type="checkbox" name="unwrap" checked> Unwrap a lone folder</label>`,
		`<option value="site">whole site: public/ and private/</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}

	var extracted ops.TransferExtractArgs
	var exported ops.TransferExportArgs
	var deleted ops.DumpArgs
	h.agent.on("files.extract", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, json.Unmarshal(raw, &extracted)
	})
	h.agent.on("files.export", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, json.Unmarshal(raw, &exported)
	})
	h.agent.on("files.archives.delete", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		return nil, json.Unmarshal(raw, &deleted)
	})
	for path, form := range map[string]url.Values{
		"/vhosts/v00006/files/extract": {"file": {"site.zip"}, "target": {" /public/shop/ "}, "replace": {"on"}, "unwrap": {"on"}},
		"/vhosts/v00006/files/export":  {"scope": {"site"}},
		"/vhosts/v00006/files/delete":  {"file": {"site.zip"}},
	} {
		if rec := b.do("POST", path, form); rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s = %d", path, rec.Code)
		}
	}
	if extracted != (ops.TransferExtractArgs{VhostID: "v00006", File: "site.zip", Target: "public/shop", Replace: true, Unwrap: true}) ||
		exported != (ops.TransferExportArgs{VhostID: "v00006", Scope: "site"}) || deleted != (ops.DumpArgs{VhostID: "v00006", File: "site.zip"}) {
		t.Errorf("agent got extract %+v, export %+v, delete %+v", extracted, exported, deleted)
	}

	path := filepath.Join(t.TempDir(), "site.zip")
	if err := os.WriteFile(path, []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.agent.onFile("files.archives.open", func(json.RawMessage) (*os.File, any, error) {
		f, err := os.Open(path)
		return f, ops.DumpFile{Name: "site.zip", Size: 2, ModTime: h.now}, err
	})
	if rec := b.do("POST", "/vhosts/v00006/files/download", url.Values{"file": {"site.zip"}}); rec.Code != http.StatusOK ||
		rec.Body.String() != "PK" || rec.Header().Get("Content-Disposition") != "attachment; filename=site.zip" {
		t.Errorf("download = %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Disposition"))
	}
}

func TestCertificatePage(t *testing.T) {
	h, b := vhostBrowser(t)
	until := h.now.Add(5 * 24 * time.Hour)
	status := ops.CertStatus{Source: "acme", NotAfter: &until, State: "renewing", Error: "DNS problem: NXDOMAIN looking up A for shop.example.com",
		LastRun: "Mon, 30 Nov 2026 10:00:00 GMT", NextRun: "Tue, 01 Dec 2026 10:00:00 GMT", Errors: 3,
		Log: []ops.MDLogEntry{{When: "Mon, 30 Nov 2026 10:00:00 GMT", Type: "message-errored", Detail: "<b>DNS</b> problem"}}}
	h.agent.on("cert.status", func(*api.Actor, string, json.RawMessage) (any, error) { return status, nil })
	h.agent.on("cert.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.CertLogView{Lines: []string{"[md:error] AH10056: processing shop.example.com: <script>"}}, nil
	})

	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	if want := `Let's Encrypt <a class="badge failed" href="/vhosts/v00006/cert" title="Certificate status and log">error</a> <span class="muted">DNS problem: NXDOMAIN looking up A for shop.example.com</span>`; !strings.Contains(body, want) {
		t.Errorf("vhost page lacks %q", want)
	}

	body = b.do("GET", "/vhosts/v00006/cert", nil).Body.String()
	for _, want := range []string{
		`<h1>Certificate</h1>`,
		`<tr><th>Next renewal run</th><td>Tue, 01 Dec 2026 10:00:00 GMT</td></tr>`,
		`<tr><th>Failed attempts</th><td>3</td></tr>`,
		`<span class="badge failed">message-errored</span> &lt;b&gt;DNS&lt;/b&gt; problem`,
		`processing shop.example.com: &lt;script&gt;`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("certificate page lacks %q", want)
		}
	}

	h.agent.on("cert.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "boom")
	})
	if body := b.do("GET", "/vhosts/v00006/cert", nil).Body.String(); !strings.Contains(body, "The log could not be read.") {
		t.Error("a log failure is not shown")
	}
}

func TestSuspendedVhostOffersNoCertificateChanges(t *testing.T) {
	h, b := vhostBrowser(t)
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); !strings.Contains(body, `action="/vhosts/v00006/cert"`) {
		t.Fatal("an active vhost's page lacks the certificate upload")
	}
	for by, word := range map[string]string{"owner": "disabled", "admin": "suspended"} {
		h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
			return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "suspended", SuspendedBy: by, Primary: "shop.example.com"}}, nil
		})
		body := b.do("GET", "/vhosts/v00006", nil).Body.String()
		if strings.Contains(body, `action="/vhosts/v00006/cert"`) || strings.Contains(body, `action="/vhosts/v00006/cert/acme"`) {
			t.Errorf("a vhost suspended by %s offers certificate changes", by)
		}
		if want := "While the vhost is " + word + ", its certificate is not renewed and cannot be changed."; !strings.Contains(body, want) {
			t.Errorf("a vhost suspended by %s lacks %q", by, want)
		}
	}
}

func TestVhostPageChangesTheSFTPPassword(t *testing.T) {
	h, b := vhostBrowser(t)
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	if !strings.Contains(body, `<form method="post" action="/vhosts/v00006/access/password" class="inline">`) ||
		!strings.Contains(body, `<label>New password (generated if empty) <input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128"></label>`) {
		t.Fatal("the vhost page lacks the SFTP password form")
	}
	if !strings.Contains(body, `One <a href="/sftp">owner SFTP account</a> can also reach all your vhosts at once.`) {
		t.Error("the vhost page does not point to the owner SFTP account")
	}
	var got ops.AccessPasswordArgs
	h.agent.on("access.password", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		return nil, json.Unmarshal(args, &got)
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00006/access/password", url.Values{"password": {"a new long password"}}), "/vhosts/v00006?")
	if got.VhostID != "v00006" || got.Password != "a new long password" {
		t.Errorf("access.password args = %+v", got)
	}
}

func TestOwnersPageShowsMFA(t *testing.T) {
	ctx := context.Background()
	h, b := adminOverviewHarness(t)
	alice := h.user("alice", store.RoleOwner, 3)
	h.user("bob", store.RoleOwner, 3)
	carol := h.user("carol", store.RoleOwner, 4)
	for _, u := range []store.User{alice, carol} {
		if err := h.store.SetTOTPSecret(ctx, u.ID, []byte("0123456789abcdefghij")); err != nil {
			t.Fatal(err)
		}
	}
	wantBody(t, b.do("GET", "/admin/owners", nil).Body.String(),
		`<span class="badge warn" title="MFA set for 1 of 2 users">MFA 1/2</span>`,
		`<span class="badge active" title="MFA set for 1 of 1 users">MFA</span>`)

	if err := h.store.SetTOTPSecret(ctx, carol.ID, nil); err != nil {
		t.Fatal(err)
	}
	wantBody(t, b.do("GET", "/admin/owners", nil).Body.String(), `<span class="badge failed" title="MFA set for 0 of 1 users">no MFA</span>`)

	required := `<span class="badge outline" title="Every user must set up MFA; one who has not is held at the Security page">required</span>`
	if strings.Contains(b.do("GET", "/admin/owners", nil).Body.String(), required) {
		t.Error("an owner whose users do not require MFA is shown as requiring it")
	}
	if err := h.store.SetTOTPRequired(ctx, carol.ID, true); err != nil {
		t.Fatal(err)
	}
	wantBody(t, b.do("GET", "/admin/owners", nil).Body.String(),
		`<span class="badge failed" title="MFA set for 0 of 1 users">no MFA</span> `+required)
	if err := h.store.SetTOTPRequired(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.do("GET", "/admin/owners", nil).Body.String(), required) != 1 {
		t.Error("an owner with only some users requiring MFA is shown as requiring it")
	}
}

func TestOwnersShowTheirLastSignIn(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerAccountDetail{Account: "o00003"}, nil
	})
	h.user("alice", store.RoleOwner, 3)
	h.user("bob", store.RoleOwner, 3)
	h.user("carol", store.RoleOwner, 4)
	h.browser().login("alice", ownerPassword)
	when := h.now.UTC().Format("2006-01-02 15:04 UTC")

	body := b.do("GET", "/admin/owners", nil).Body.String()
	wantBody(t, body, `<th class="wide-only">Last sign-in</th>`, `<span title="alice from 192.0.2.10">`+when+`</span>`)
	if strings.Count(body, `<span class="muted">never</span>`) != 1 {
		t.Error("the owner whose users never signed in is not shown as never")
	}
	wantBody(t, b.do("GET", "/admin/owners/3", nil).Body.String(),
		"last sign-in "+when+" from 192.0.2.10", "never signed in")
}

func TestAuditLogPages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("audit.count", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.AuditCount{Total: 120}, nil })
	var offsets []int
	h.agent.on("audit.list", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.AuditListArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		offsets = append(offsets, a.Offset)
		return []state.AuditEntry{{ID: int64(120 - a.Offset), Op: "vhost.create", Actor: "{}", Args: "{}", Result: "ok"}}, nil
	})
	body := b.do("GET", "/admin/audit", nil).Body.String()
	wantBody(t, body, `<input class="small" type="number" name="page" autocomplete="off" min="1" max="5" value="1" aria-label="Page number"> of 5</label>`,
		`<span class="muted">120 entries</span>`, `<a class="step" href="/admin/audit?page=2" rel="next" title="Older">`, `<a class="step" href="/admin/audit?page=5" title="Oldest">`,
		`<span class="step" aria-disabled="true" title="Newer">`)
	body = b.do("GET", "/admin/audit?page=2", nil).Body.String()
	wantBody(t, body, `value="2" aria-label="Page number"`, `<a class="step" href="/admin/audit" rel="prev" title="Newer">`, `<a class="step" href="/admin/audit?page=3" rel="next" title="Older">`)
	body = b.do("GET", "/admin/audit?page=99", nil).Body.String()
	wantBody(t, body, `value="5" aria-label="Page number"`, `<span class="step" aria-disabled="true" title="Oldest">`)
	b.do("GET", "/admin/audit?page=-4", nil)
	if want := []int{0, 25, 100, 0}; !slices.Equal(offsets, want) {
		t.Errorf("offsets = %v, want %v", offsets, want)
	}

	h.agent.on("audit.count", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.AuditCount{Total: 3}, nil })
	if body := b.do("GET", "/admin/audit", nil).Body.String(); strings.Contains(body, `class="pager"`) {
		t.Error("a single page shows the pager")
	}
}

func TestAuditLogFilter(t *testing.T) {
	h, b := adminOverviewHarness(t)
	alice := h.user("alice", store.RoleOwner, 3)
	var counted []ops.AuditFilterArgs
	var listed []ops.AuditListArgs
	h.agent.on("audit.count", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var f ops.AuditFilterArgs
		counted = append(counted, f)
		return ops.AuditCount{Total: 60}, json.Unmarshal(raw, &counted[len(counted)-1])
	})
	h.agent.on("audit.list", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		listed = append(listed, ops.AuditListArgs{})
		return []state.AuditEntry{}, json.Unmarshal(raw, &listed[len(listed)-1])
	})
	user := strconv.FormatInt(alice.ID, 10)
	body := b.do("GET", "/admin/audit?q=+shop.example.com+&user="+user+"&result=failed&page=2", nil).Body.String()
	want := ops.AuditFilterArgs{Query: "shop.example.com", UserID: alice.ID, Result: "failed"}
	if len(counted) != 1 || counted[0] != want || len(listed) != 1 || listed[0].AuditFilterArgs != want || listed[0].Offset != 25 {
		t.Errorf("count %+v, list %+v; want filter %+v at offset 25", counted, listed, want)
	}
	wantBody(t, body, `<form method="get" action="/admin/audit" class="grid list-filter" role="search" data-filter>`,
		`<input type="search" name="q" value="shop.example.com" maxlength="200" autocomplete="off"`, `<option value="`+user+`" selected>alice</option>`,
		`<option value="failed" selected>Failed</option>`, `<a class="button secondary" href="/admin/audit">Clear</a>`, "No entries match.",
		`<a class="step" href="/admin/audit?page=3&amp;q=shop.example.com&amp;result=failed&amp;user=`+user+`" rel="next" title="Older">`,
		`<a class="step" href="/admin/audit?q=shop.example.com&amp;result=failed&amp;user=`+user+`" rel="prev" title="Newer">`,
		`<option value="root">root</option>`, `>root-admin (admin)</option>`,
		`<input type="hidden" name="q" value="shop.example.com"><input type="hidden" name="result" value="failed"><input type="hidden" name="user" value="`+user+`">`)

	counted = nil
	b.do("GET", "/admin/audit?user=root&result=maybe", nil)
	if len(counted) != 1 || counted[0] != (ops.AuditFilterArgs{Root: true}) {
		t.Errorf("root and an unknown result = %+v", counted)
	}
	counted = nil
	b.do("GET", "/admin/audit?user=-3", nil)
	if len(counted) != 1 || counted[0] != (ops.AuditFilterArgs{}) {
		t.Errorf("a bad user = %+v", counted)
	}
}

func TestAuditLogCountsAOnePageSearchOnce(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("audit.count", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.AuditCount{Total: 3}, nil })
	h.agent.on("audit.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []any{}, nil })
	if n := strings.Count(b.do("GET", "/admin/audit?q=vhost", nil).Body.String(), "3 entries match."); n != 1 {
		t.Errorf("a one-page search says how many match %d times", n)
	}
}

func TestAuditLogRows(t *testing.T) {
	h, b := adminOverviewHarness(t)
	alice := h.user("alice", store.RoleOwner, 3)
	admin, err := h.store.GetUserByName(context.Background(), "root-admin")
	if err != nil {
		t.Fatal(err)
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	h.agent.on("audit.count", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.AuditCount{Total: 5}, nil })
	h.agent.on("audit.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []state.AuditEntry{
			{Op: "db.create", Actor: `{"caller_uid":990,"user_id":` + id(alice.ID) + `,"role":"owner","owner_id":3}`,
				Args: `{"vhost_id":"v00001","suffix":"app","replace":true}`, Result: "job 0123456789abcdef0123456789abcdef: apply_failed"},
			{Op: "vhost.create", Actor: `{"caller_uid":990,"user_id":` + id(admin.ID) + `,"role":"owner","owner_id":3,"impersonated_by":` + id(admin.ID) + `}`,
				Args: `{}`, Result: "ok"},
			{Op: "owner.create", Actor: `{"caller_uid":0}`, Args: `{"name":"Acme Ltd","limits":{"disk_mb":10240,"php":{"versions":["8.3","8.4"]}}}`, Result: "conflict"},
			{Op: "vhost.list", Actor: `{"caller_uid":990,"user_id":99}`, Args: `{}`, Result: "ok"},
			{Op: "notify.poll", Actor: `{"caller_uid":990}`, Args: `{}`, Result: "ok"},
		}, nil
	})
	body := b.do("GET", "/admin/audit", nil).Body.String()
	wantBody(t, body,
		`<td>db.create<br><small><a class="muted" href="/admin/audit?user=`+id(alice.ID)+`" title="Entries by alice">alice</a></small></td>`,
		`<td class="wrap"><code>replace=true</code> <code>suffix=app</code> <code>vhost_id=v00001</code> </td>`,
		`<span title="job 0123456789abcdef0123456789abcdef">job </span><span class="badge failed">apply_failed</span>`,
		`<a class="muted" href="/admin/audit?user=`+id(admin.ID)+`" title="Entries by root-admin as Acme Ltd [3]">root-admin as Acme Ltd [3]</a>`,
		`<span class="badge active">ok</span>`, `<a class="muted" href="/admin/audit?user=root" title="Entries by root">root</a>`, `<code>limits.disk_mb=10240</code> <code>limits.php.versions=8.3, 8.4</code> <code>name=Acme Ltd</code>`, `<span class="badge failed">conflict</span>`,
		`>user 99</a>`, `<span class="muted">panel</span>`)
	if strings.Contains(body, "caller_uid") {
		t.Error("the page shows the raw actor")
	}
}

func TestTheServerHashesRealPasswordsByDefault(t *testing.T) {
	srv, err := New(Config{Hostname: "panel.example.com", TLSAddr: ":8443"}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.passwords != auth.Passwords {
		t.Error("a server built without a hasher does not use auth.Passwords")
	}
}
