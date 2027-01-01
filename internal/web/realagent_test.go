package web

import (
	"bufio"
	"context"
	"encoding/base32"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/platform"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/state/statetest"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/web/store"
)

const testWebUID = 990

// inProcessAgent serves each call on a fresh socketpair, as DialAgent does over the socket.
type inProcessAgent struct {
	t     *testing.T
	srv   func() *agent.Server
	store *state.Store
}

func (a *inProcessAgent) Call(ctx context.Context, op string, actor *api.Actor, totp string, args, result any) error {
	return a.serve(func(c *agent.Client) error { return c.Call(ctx, op, actor, totp, args, result) })
}

func (a *inProcessAgent) CallFile(ctx context.Context, op string, actor *api.Actor, totp string, args, result any) (*os.File, error) {
	var f *os.File
	err := a.serve(func(c *agent.Client) error {
		var err error
		f, err = c.CallFile(ctx, op, actor, totp, args, result)
		return err
	})
	return f, err
}

func (a *inProcessAgent) serve(call func(*agent.Client) error) error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	conn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			a.t.Fatal(err)
		}
		return c
	}
	server, client := conn(fds[0]).(*net.UnixConn), conn(fds[1])
	srv := a.srv()
	a.t.Cleanup(srv.WaitJobs)
	done := make(chan struct{})
	go func() {
		srv.ServeConn(context.Background(), server)
		close(done)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()
	return call(agent.NewClient(client))
}

type realHarness struct {
	*harness
	state  *state.Store
	run    *system.Fake
	secret []byte
	admin  store.User
}

// newRealHarness runs the panel against the agent's real operations, with a fake host.
func newRealHarness(t *testing.T) *realHarness {
	t.Helper()
	ctx := context.Background()
	st := statetest.Open(t)
	plat, err := platform.ForMajor(9)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, base := range []string{ops.BaseWWW, ops.BaseJail, ops.BaseFPMRun, ops.BaseArchive} {
		if err := os.MkdirAll(filepath.Join(root, base), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(mountinfo, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run := &system.Fake{}
	host := &ops.Host{Run: run, Files: render.Writer{Root: root}, Platform: plat,
		FS:         &ops.HostFS{Root: root, MountInfo: mountinfo, Chown: func(*os.Root, string, int, int) error { return nil }},
		WaitSocket: func(context.Context, string, string) error { return nil }}
	gate := &agent.TOTPGate{Store: st}
	reg := agent.NewRegistry()
	(&agent.Server{Registry: reg, Store: st}).RegisterJobGet()
	ops.RegisterAdmin(reg, st, gate)
	ops.RegisterOwners(reg, st, host)
	ops.RegisterCollaborators(reg, st, host)
	ops.RegisterPHP(reg, st, host)
	ops.RegisterSQLSrv(reg, st, host)
	ops.RegisterVhosts(reg, st, host)
	ag := &inProcessAgent{t: t, store: st, srv: func() *agent.Server {
		return &agent.Server{WebUID: testWebUID, Registry: reg, Store: st, Gate: gate,
			PeerUID: func(*net.UnixConn) (uint32, error) { return testWebUID, nil }}
	}}

	h := newHarness(t)
	h.srv.agent = ag
	rh := &realHarness{harness: h, state: st, run: run}
	h.agent = nil

	// The first admin exists in both databases, as paddock setup leaves it.
	rh.admin = h.user("root-admin", store.RoleAdmin, 0)
	root0 := &inProcessAgent{t: t, store: st, srv: func() *agent.Server {
		return &agent.Server{WebUID: testWebUID, Registry: reg, Store: st, Gate: gate,
			PeerUID: func(*net.UnixConn) (uint32, error) { return 0, nil }}
	}}
	var enrolled ops.TOTPEnrollment
	if err := root0.Call(ctx, "admin.add", nil, "", ops.AdminAddArgs{UserID: rh.admin.ID, Username: "root-admin"}, &enrolled); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(enrolled.TOTPURI)
	if err != nil {
		t.Fatal(err)
	}
	if rh.secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret")); err != nil {
		t.Fatal(err)
	}
	if err := st.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	return rh
}

// adminCode returns the admin's TOTP code at the harness time. The agent checks codes against
// the real clock, so tests that use it keep the harness clock near now.
func (rh *realHarness) adminCode() string {
	return auth.TOTPCode(rh.secret, auth.TOTPStep(time.Now()))
}

func (rh *realHarness) adminBrowser() *browser {
	rh.t.Helper()
	b := rh.browser()
	wantRedirect(rh.t, b.login("root-admin", ownerPassword), "/login/totp")
	wantRedirect(rh.t, b.do("POST", "/login/totp", url.Values{"code": {rh.adminCode()}}), "/dashboard")
	return b
}

// ownerWithVhost creates an owner, its panel user, and one active vhost directly in state.
func (rh *realHarness) ownerWithVhost(name, user, domain string) (state.Owner, state.Vhost) {
	rh.t.Helper()
	ctx := context.Background()
	o, err := rh.state.CreateOwner(ctx, name, multiSiteLimits())
	if err != nil {
		rh.t.Fatal(err)
	}
	v, err := rh.state.CreateVhost(ctx, o.ID, "8.3", domain, nil)
	if err != nil {
		rh.t.Fatal(err)
	}
	if err := rh.state.SetVhostStatus(ctx, v.N, state.VhostActive); err != nil {
		rh.t.Fatal(err)
	}
	rh.user(user, store.RoleOwner, o.ID)
	return o, v
}

func TestOwnersSeeOnlyTheirOwnVhosts(t *testing.T) {
	rh := newRealHarness(t)
	rh.now = time.Now()
	_, va := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	_, vb := rh.ownerWithVhost("Bobco", "bob", "b.example.com")
	alice := rh.browser()
	wantRedirect(t, alice.login("alice", ownerPassword), "/dashboard")

	if rec := alice.do("GET", "/vhosts/"+va.ID, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "a.example.com") {
		t.Fatalf("own vhost = %d", rec.Code)
	}
	if rec := alice.do("GET", "/vhosts", nil); strings.Contains(rec.Body.String(), "b.example.com") {
		t.Error("list shows another owner's vhost")
	}
	for _, req := range []struct{ method, path string }{
		{"GET", "/vhosts/" + vb.ID},
		{"POST", "/vhosts/" + vb.ID + "/databases"},
		{"POST", "/vhosts/" + vb.ID + "/cert"},
	} {
		var form url.Values
		if req.method == "POST" {
			form = url.Values{"suffix": {"x"}, "chain": {"x"}, "key": {"x"}}
		}
		if rec := alice.do(req.method, req.path, form); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", req.method, req.path, rec.Code)
		}
	}
	if rec := alice.do("GET", "/admin/owners", nil); rec.Code != http.StatusNotFound {
		t.Errorf("owner reached an admin page: %d", rec.Code)
	}
}

func TestAdminActionWithoutTOTPFailsAtTheAgent(t *testing.T) {
	rh := newRealHarness(t)
	rh.now = time.Now()
	b := rh.adminBrowser()
	// Login opened the agent's admin window; close it so only a fresh code works.
	if err := rh.state.OpenAdminWindow(context.Background(), rh.admin.ID, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec := b.do("POST", "/admin/owners", url.Values{"name": {"Acme"}, "username": {"alice"}})
	wantRedirect(t, rec, "/admin/owners?error=")
	if owners, _ := rh.state.ListOwners(context.Background()); len(owners) != 0 {
		t.Fatal("owner created without a code")
	}
	entries, err := rh.state.ListAudit(context.Background(), 0, 0, 1)
	if err != nil || entries[0].Op != "owner.create" || entries[0].Result != string(api.CodeTOTPRequired) {
		t.Errorf("the agent did not refuse: %+v, %v", entries, err)
	}
	if rec := b.do("GET", "/admin/owners", nil); !strings.Contains(rec.Body.String(), "Confirm admin access") {
		t.Error("admin page did not ask for a code")
	}

	// Login used this step's code; the next step's is fresh and within the allowed skew.
	next := auth.TOTPCode(rh.secret, auth.TOTPStep(time.Now())+1)
	rec = b.do("POST", "/admin/owners", url.Values{"name": {"Acme"}, "username": {"alice"}, "totp": {next}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "shown only once") {
		t.Fatalf("create with a code = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := rh.store.GetUserByName(context.Background(), "alice"); err != nil {
		t.Error("panel user not created")
	}
}

func TestImpersonationRecordsBothIdentities(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, v := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	alice, _ := rh.store.GetUserByName(ctx, "alice")
	b := rh.adminBrowser()
	before := b.cookie
	wantRedirect(t, b.do("POST", "/admin/owners/"+itoa(o.ID)+"/impersonate", url.Values{}), "/dashboard")
	if b.cookie == before {
		t.Error("session not rotated when impersonation started")
	}
	rec := b.do("GET", "/vhosts/"+v.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("impersonated vhost page = %d", rec.Code)
	}
	wantBody(t, rec.Body.String(), "Acting as owner <strong>Acme</strong> ["+itoa(o.ID)+"].")
	if rec := b.do("POST", "/vhosts/"+v.ID+"/databases", url.Values{"suffix": {"app"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("impersonated db.create = %d %.300s", rec.Code, rec.Body.String())
	}
	entries, err := rh.state.ListAudit(ctx, 0, 0, 1)
	want := `"user_id":` + itoa(rh.admin.ID) + `,"role":"owner","owner_id":` + itoa(o.ID) + `,"impersonated_by":` + itoa(rh.admin.ID)
	if err != nil || entries[0].Op != "db.create" || !strings.Contains(entries[0].Actor, want) {
		t.Errorf("audit actor = %+v, want %s", entries, want)
	}
	notes, _ := rh.store.RecentNotifications(ctx, alice.ID, 5)
	if len(notes) != 1 || notes[0].Kind != "impersonation" {
		t.Errorf("owner notifications = %+v", notes)
	}
	wantRedirect(t, b.do("POST", "/admin/impersonate/stop", url.Values{}), "/admin/owners")
	se, _ := rh.store.GetSession(ctx, hashToken(b.cookie))
	if se.Impersonating != 0 {
		t.Error("still impersonating after stop")
	}
}

func TestApplyFailureStreamsToTheOwner(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, v := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	alice := rh.browser()
	alice.login("alice", ownerPassword)
	if err := rh.store.MarkNotificationsRead(ctx, mustUser(t, rh.store, "alice").ID, 0); err != nil {
		t.Fatal(err)
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := ioPipe()
	req := httptest.NewRequestWithContext(streamCtx, "GET", "https://panel.example.com:8443/notifications/stream", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: alice.cookie})
	go func() {
		rh.srv.Handler().ServeHTTP(&streamRecorder{w: pw, header: http.Header{}}, req)
		_ = pw.Close()
	}()
	lines := bufio.NewScanner(pr)

	rh.run.On("/usr/sbin/apachectl").Fail("AH00526: Syntax error").Times(1)
	chain, key := uploadPair(t, "a.example.com")
	wantRedirect(t, alice.do("POST", "/vhosts/"+v.ID+"/cert", url.Values{"chain": {chain}, "key": {key}}), "/vhosts/"+v.ID+"?error=")
	if err := rh.srv.pollOnce(ctx); err != nil {
		t.Fatal(err)
	}

	got := make(chan string, 1)
	go func() {
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "data: ") {
				got <- lines.Text()
				return
			}
		}
	}()
	select {
	case data := <-got:
		if !strings.Contains(data, `"kind":"apply_failed"`) || !strings.Contains(data, "cert.upload") {
			t.Errorf("streamed %s", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification streamed")
	}
	_ = o
}

// TestTemplatesGuardActionsWithCan checks that every form posting to a route that needs a
// permission beyond the user's own account sits in a template that checks that permission.
func TestTemplatesGuardActionsWithCan(t *testing.T) {
	h := newHarness(t)
	rt := &Router{}
	h.srv.routes(rt)
	mux := http.NewServeMux()
	perms := map[string]Permission{}
	for _, r := range rt.routes {
		key := r.Method + " " + r.Pattern
		perms[key] = r.Perm
		mux.Handle(key, http.NotFoundHandler())
	}
	form := regexp.MustCompile(`<form\b[^>]*>`)
	action := regexp.MustCompile(`action="([^"]+)"`)
	method := regexp.MustCompile(`method="([a-z]+)"`)
	expr := regexp.MustCompile(`\{\{[^}]*\}\}`)
	err := fs.WalkDir(templateFiles, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := templateFiles.ReadFile(path)
		if err != nil {
			return err
		}
		for _, tag := range form.FindAllString(string(body), -1) {
			m := action.FindStringSubmatch(tag)
			if m == nil {
				continue
			}
			verb := "POST"
			if mm := method.FindStringSubmatch(tag); mm != nil && mm[1] == "get" {
				verb = "GET"
			}
			// A form posting to another site, such as phpMyAdmin's sign-on, needs no route here,
			// and the confirm page repeats a request the router already checked.
			if strings.HasPrefix(m[1], "https://") || strings.HasPrefix(m[1], "{{") {
				continue
			}
			// A browser keeps the fragment to itself.
			target, _, _ := strings.Cut(expr.ReplaceAllString(m[1], "x"), "#")
			req := httptest.NewRequestWithContext(context.Background(), verb, target, nil)
			_, pattern := mux.Handler(req)
			perm, ok := perms[pattern]
			if !ok {
				t.Errorf("%s sends %s to %s, which no route serves", path, verb, m[1])
				continue
			}
			// A GET form only reads, so the route's own permission is guard enough.
			if verb == "GET" || perm == PermPublic || perm == PermPending || perm == PermSelf {
				continue
			}
			if !strings.Contains(string(body), `.Can "`+string(perm)+`"`) {
				t.Errorf("%s posts to %s (%s) without {{if .Can %q}}", path, m[1], perm, perm)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDisablingAnOwnerSignsTheirUsersOut(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	rh.run.On("/usr/sbin/sshd", "-T").Return(system.Result{Stdout: []byte("denygroups paddock-locked\n")}, nil)
	o, v := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	alice := rh.browser()
	wantRedirect(t, alice.login("alice", ownerPassword), "/dashboard")
	b := rh.adminBrowser()
	page := "/admin/owners/" + itoa(o.ID)

	wantRedirect(t, b.do("POST", page+"/disable", url.Values{}), page+"?flash=")
	if rec := alice.do("GET", "/vhosts/"+v.ID, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("disabled owner's session still works: %d", rec.Code)
	}
	if rec := rh.browser().login("alice", ownerPassword); strings.HasPrefix(rec.Header().Get("Location"), "/dashboard") {
		t.Error("disabled owner signed in")
	}
	if got, _ := rh.state.GetOwner(ctx, o.ID); !got.Disabled {
		t.Error("the agent does not know the owner is disabled")
	}
	rec := b.do("GET", page, nil)
	wantBody(t, rec.Body.String(), `<span class="badge failed">disabled</span>`, `action="`+page+`/enable"`)
	if strings.Contains(rec.Body.String(), page+"/impersonate") {
		t.Error("the page offers to act as a disabled owner")
	}
	wantRedirect(t, b.do("POST", page+"/impersonate", url.Values{}), page+"?error=")

	wantRedirect(t, b.do("POST", page+"/enable", url.Values{}), page+"?flash=")
	rh.now = rh.now.Add(time.Minute) // past the sign-in backoff of the refused attempt
	wantRedirect(t, rh.browser().login("alice", ownerPassword), "/dashboard")

	list := b.do("GET", "/admin/owners", nil).Body.String()
	wantBody(t, list, `action="`+page+`/disable"`, `<input type="hidden" name="next" value="/admin/owners">`, `action="`+page+`/impersonate"`)
	wantRedirect(t, b.do("POST", page+"/disable", url.Values{"next": {"/admin/owners"}}), "/admin/owners?flash=")
	list = b.do("GET", "/admin/owners", nil).Body.String()
	wantBody(t, list, `action="`+page+`/enable"`)
	if strings.Contains(list, page+"/impersonate") {
		t.Error("the list offers to act as a disabled owner")
	}
	wantRedirect(t, b.do("POST", page+"/enable", url.Values{"next": {"/admin/owners"}}), "/admin/owners?flash=")
	wantRedirect(t, b.do("POST", page+"/impersonate", url.Values{}), "/dashboard")
}

func TestRenamingAnOwnerAndTheirUser(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, _ := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	rh.user("bob", store.RoleOwner, o.ID)
	b := rh.adminBrowser()
	page := "/admin/owners/" + itoa(o.ID)

	wantRedirect(t, b.do("POST", page+"/name", url.Values{"name": {"Acme Ltd"}}), page+"?flash=")
	if got, _ := rh.state.GetOwner(ctx, o.ID); got.Name != "Acme Ltd" {
		t.Errorf("owner name = %q", got.Name)
	}
	wantRedirect(t, b.do("POST", page+"/name", url.Values{"name": {" "}}), page+"?error=")

	alice := mustUser(t, rh.store, "alice")
	path := page + "/users/" + itoa(alice.ID) + "/username"
	wantRedirect(t, b.do("POST", path, url.Values{"username": {"bob"}}), page+"?error=")
	wantRedirect(t, b.do("POST", path, url.Values{"username": {"Not Valid"}}), page+"?error=")
	rec := b.do("POST", path, url.Values{"username": {"alice.smith"}})
	wantRedirect(t, rec, page+"?flash=")
	if strings.Contains(rec.Header().Get("Location"), "authenticator") {
		t.Errorf("flash for a user without a second factor = %s", rec.Header().Get("Location"))
	}
	if u, err := rh.store.GetUser(ctx, alice.ID); err != nil || u.Username != "alice.smith" {
		t.Errorf("user = %+v, %v", u, err)
	}
	notes, _ := rh.store.RecentNotifications(ctx, alice.ID, 5)
	if len(notes) == 0 || notes[0].Kind != "username" || !strings.Contains(notes[0].Message, "alice.smith") ||
		strings.Contains(notes[0].Message, "authenticator") {
		t.Errorf("notifications = %+v", notes)
	}

	bob := mustUser(t, rh.store, "bob")
	if err := rh.store.SetTOTPSecret(ctx, bob.ID, []byte("0123456789abcdefghij")); err != nil {
		t.Fatal(err)
	}
	rec = b.do("POST", page+"/users/"+itoa(bob.ID)+"/username", url.Values{"username": {"robert"}})
	wantRedirect(t, rec, page+"?flash=")
	if flash, _ := url.ParseQuery(strings.SplitN(rec.Header().Get("Location"), "?", 2)[1]); !strings.Contains(flash.Get("flash"), "authenticator app keeps listing bob") {
		t.Errorf("flash = %q", flash.Get("flash"))
	}
	if notes, _ := rh.store.RecentNotifications(ctx, bob.ID, 5); len(notes) == 0 || !strings.Contains(notes[0].Message, "authenticator app still lists bob") {
		t.Errorf("bob's notifications = %+v", notes)
	}
	wantRedirect(t, rh.browser().login("alice.smith", ownerPassword), "/dashboard")

	rh.ownerWithVhost("Other", "carol", "c.example.com")
	carol := mustUser(t, rh.store, "carol")
	if rec := b.do("POST", page+"/users/"+itoa(carol.ID)+"/username", url.Values{"username": {"x-carol"}}); rec.Code != http.StatusNotFound {
		t.Errorf("renamed another owner's user: %d", rec.Code)
	}
}

// multiSiteLimits are state.DefaultLimits with room for the several vhosts and databases a test
// makes.
func multiSiteLimits() state.Limits {
	l := state.DefaultLimits()
	l.MaxVhosts, l.MaxDatabases, l.MaxDBUsers, l.MaxAccessAccounts = 5, 10, 10, 5
	return l
}

// freshAdminCode is a code from the next time step, since signing in used the current one.
func (rh *realHarness) freshAdminCode() string {
	return auth.TOTPCode(rh.secret, auth.TOTPStep(time.Now())+1)
}

// An admin who is not acting as an owner changes an owner's site only through the admin gate:
// with the window closed the panel asks for a code, and reads still work.
func TestAdminChangesToOwnerSitesNeedTheGate(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, v := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	b := rh.adminBrowser()
	if err := rh.state.CloseAdminWindow(ctx, rh.admin.ID); err != nil {
		t.Fatal(err)
	}

	if rec := b.do("GET", "/vhosts/"+v.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("a locked admin reading a vhost = %d", rec.Code)
	}
	rec := b.do("POST", "/vhosts/"+v.ID+"/databases", url.Values{"suffix": {"app"}})
	wantBody(t, rec.Body.String(), "Confirm admin access", `<input type="hidden" name="next" value="/vhosts/`+v.ID+`?tab=databases">`)
	if dbs, _ := rh.state.ListDatabases(ctx, v.N); len(dbs) != 0 {
		t.Fatalf("a locked admin created %v", dbs)
	}

	rec = b.do("POST", "/vhosts/"+v.ID+"/databases", url.Values{"suffix": {"app"}, "totp": {rh.freshAdminCode()}})
	wantRedirect(t, rec, "/vhosts/"+v.ID+"?tab=databases&flash=Database+created.")
	if dbs, _ := rh.state.ListDatabases(ctx, v.N); len(dbs) != 1 {
		t.Errorf("with a code, databases = %v", dbs)
	}
	// The code opened the admin window, so the next change needs none.
	wantRedirect(t, b.do("POST", "/vhosts/"+v.ID+"/databases", url.Values{"suffix": {"two"}}), "/vhosts/"+v.ID+"?tab=databases&flash=Database+created.")

	// A window root opened with paddock admin unlock is obeyed the same way.
	if err := rh.state.CloseAdminWindow(ctx, rh.admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := rh.state.OpenAdminWindow(ctx, rh.admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, b.do("POST", "/vhosts/"+v.ID+"/databases", url.Values{"suffix": {"three"}}), "/vhosts/"+v.ID+"?tab=databases&flash=Database+created.")
	if dbs, _ := rh.state.ListDatabases(ctx, v.N); len(dbs) != 3 {
		t.Errorf("with the window open, databases = %v", dbs)
	}

	if err := rh.state.CloseAdminWindow(ctx, rh.admin.ID); err != nil {
		t.Fatal(err)
	}
	before := b.cookie
	wantBody(t, b.do("GET", "/admin/owners/"+itoa(o.ID), nil).Body.String(), "Confirm admin access")
	rec = b.do("POST", "/admin/owners/"+itoa(o.ID)+"/impersonate", url.Values{})
	wantBody(t, rec.Body.String(), "Confirm admin access")
	if b.cookie != before {
		t.Error("impersonation started with the admin window closed")
	}
}

// Adding, disabling and removing an owner's user go through the real agent, which audits each.
func TestOwnerUsersThroughTheAgent(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, _ := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	b := rh.adminBrowser()
	page := "/admin/owners/" + itoa(o.ID)

	wantRedirect(t, b.do("POST", page+"/users", url.Values{"username": {"bob"}, "password": {"Correct-Horse-7Battery"}}), page+"?flash=")
	bob := mustUser(t, rh.store, "bob")
	wantRedirect(t, b.do("POST", page+"/users/"+itoa(bob.ID)+"/disable", url.Values{}), page+"?flash=")
	if got, _ := rh.store.GetUser(ctx, bob.ID); !got.UserDisabled {
		t.Error("bob is not disabled")
	}
	wantRedirect(t, b.do("POST", page+"/users/"+itoa(bob.ID)+"/remove", url.Values{}), page+"?flash=")
	if _, err := rh.store.GetUser(ctx, bob.ID); err == nil {
		t.Error("bob is still there")
	}

	wantRedirect(t, b.do("POST", page+"/users", url.Values{"username": {"carol"}, "password": {"Correct-Horse-8Battery"}}), page+"?flash=")
	carol := mustUser(t, rh.store, "carol")
	wantRedirect(t, b.do("POST", page+"/users/"+itoa(carol.ID)+"/primary", url.Values{}), page+"?flash=")
	if got, _ := rh.store.GetUser(ctx, carol.ID); !got.Primary {
		t.Error("carol is not primary")
	}

	entries, err := rh.state.ListAudit(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(en state.AuditEntry) bool {
		return en.Op == "owner.user.primary" && en.Result == "ok" && strings.Contains(en.Args, `"username":"carol"`)
	}) {
		t.Errorf("no ok audit entry for owner.user.primary about carol; entries %+v", entries)
	}
	seen := map[string]bool{}
	for _, en := range entries {
		if strings.Contains(en.Args, `"username":"bob"`) {
			seen[en.Op] = en.Result == "ok"
		}
		if strings.Contains(en.Args, "Correct-Horse") {
			t.Errorf("audit entry carries the password: %+v", en)
		}
	}
	for _, op := range []string{"owner.user.create", "owner.user.disable", "owner.user.remove"} {
		if !seen[op] {
			t.Errorf("no ok audit entry for %s about bob; entries %+v", op, entries)
		}
	}
}

// A collaborator an admin added and granted one site reaches only that site through the real
// agent, which learns who the owner's users are from the panel.
func TestCollaboratorThroughTheAgent(t *testing.T) {
	ctx := context.Background()
	rh := newRealHarness(t)
	rh.now = time.Now()
	o, a := rh.ownerWithVhost("Acme", "alice", "a.example.com")
	b, err := rh.state.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rh.state.SetVhostStatus(ctx, b.N, state.VhostActive); err != nil {
		t.Fatal(err)
	}
	admin := rh.adminBrowser()
	page := "/admin/owners/" + itoa(o.ID)
	wantRedirect(t, admin.do("POST", page+"/users", url.Values{"username": {"bob"}, "password": {"Correct-Horse-7Battery"}}), page+"?flash=")
	bob := mustUser(t, rh.store, "bob")
	// No collaborator of the owner has a site yet, which is how every collaborator starts.
	wantBody(t, admin.do("GET", page, nil).Body.String(), `action="`+page+"/users/"+itoa(bob.ID)+`/sites"`,
		`<input type="checkbox" name="vhost" value="`+a.ID+`" id="site-`+itoa(bob.ID)+`-`+a.ID+`"></td>`)
	wantRedirect(t, admin.do("POST", page+"/users/"+itoa(bob.ID)+"/sites", url.Values{"vhost": {a.ID}}), page+"?flash=")
	wantBody(t, admin.do("GET", page, nil).Body.String(), `<input type="checkbox" name="vhost" value="`+a.ID+`" id="site-`+itoa(bob.ID)+`-`+a.ID+`" checked></td>`,
		`<summary>Sites: 1 of 2</summary>`)

	alice := rh.browser()
	wantRedirect(t, alice.login("alice", ownerPassword), "/")
	if body := alice.do("GET", "/vhosts", nil).Body.String(); !strings.Contains(body, "a.example.com") || !strings.Contains(body, "b.example.com") {
		t.Error("the primary user does not see both sites")
	}

	bobs := rh.browser()
	wantRedirect(t, bobs.login("bob", "Correct-Horse-7Battery"), "/")
	body := bobs.do("GET", "/vhosts", nil).Body.String()
	if !strings.Contains(body, "a.example.com") || strings.Contains(body, "b.example.com") {
		t.Errorf("the collaborator's vhosts list shows the wrong sites:\n%.2000s", body)
	}
	if rec := bobs.do("GET", "/vhosts/"+a.ID, nil); rec.Code != http.StatusOK {
		t.Errorf("the granted site = %d", rec.Code)
	}
	if rec := bobs.do("GET", "/vhosts/"+b.ID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the site not granted = %d, want 404", rec.Code)
	}

	wantRedirect(t, admin.do("POST", page+"/users/"+itoa(bob.ID)+"/disable", url.Values{}), page+"?flash=")
	if acc, err := rh.state.OwnerUserAccess(ctx, o.ID, bob.ID); err != nil || !acc.Disabled {
		t.Errorf("the agent's copy of bob after disabling = %+v, %v", acc, err)
	}
}
