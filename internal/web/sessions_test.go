package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

func TestSessionsPageListsAndEndsSessions(t *testing.T) {
	ctx := context.Background()
	h, admin := adminOverviewHarness(t)
	alice := h.user("alice", store.RoleOwner, 3)
	owner := h.browser()
	owner.login("alice", ownerPassword)
	now := h.srv.now()
	if err := h.store.CreateSession(ctx, store.Session{TokenHash: "stale", UserID: alice.ID, CreatedAt: now.Add(-13 * time.Hour),
		LastSeen: now, IP: "198.51.100.7", UserAgent: "stale", AuthAt: now, CSRFToken: "c"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.CreateSession(ctx, store.Session{TokenHash: "pending", UserID: alice.ID, CreatedAt: now, LastSeen: now,
		IP: "203.0.113.5", UserAgent: strings.Repeat("Mozilla/5.0 ", 10), AuthAt: now, CSRFToken: "c"}); err != nil {
		t.Fatal(err)
	}
	ops := h.user("ops-admin", store.RoleAdmin, 0)
	if err := h.store.CreateSession(ctx, store.Session{TokenHash: "acting", UserID: ops.ID, CreatedAt: now, LastSeen: now, MFAAt: now,
		IP: "203.0.113.6", UserAgent: "x", AuthAt: now, CSRFToken: "c"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetImpersonating(ctx, "acting", 4); err != nil {
		t.Fatal(err)
	}
	var sent []string
	h.agent.on("session.end", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return nil, nil
	})

	page := admin.do("GET", "/admin/sessions", nil).Body.String()
	wantBody(t, page, `<a href="/admin/sessions" aria-current="page">Sessions</a>`,
		`root-admin <span class="muted">(this session)</span>`, `<span class="badge">admin</span>`,
		`alice`, `<span class="muted">of <a href="/admin/owners/3">Acme Ltd</a></span>`,
		`A session ends after 30 minutes without activity for owners and 20 for admins, and after 12 hours in any case.`,
		`<span class="badge warn">MFA pending</span>`, `<span class="badge suspended">acting as Blue Fox</span>`,
		`<span class="muted" title="`+strings.Repeat("Mozilla/5.0 ", 10)+`">`+strings.Repeat("Mozilla/5.0 ", 5)+`…</span>`)
	if strings.Contains(page, "198.51.100.7") {
		t.Error("the list shows a session past its lifetime")
	}
	sessions, err := h.store.ListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var aliceID, mine int64
	for _, se := range sessions {
		switch {
		case se.TokenHash == "stale":
		case se.UserID == alice.ID:
			aliceID = se.ID
		default:
			mine = se.ID
		}
	}
	wantBody(t, page, `<button type="submit" name="sid" value="`+strconv.FormatInt(aliceID, 10)+`" class="danger"`)
	if strings.Contains(page, `name="sid" value="`+strconv.FormatInt(mine, 10)+`"`) {
		t.Error("the list offers to end the admin's own session")
	}

	wantRedirect(t, admin.do("POST", "/admin/sessions/end", url.Values{"sid": {strconv.FormatInt(mine, 10)}}),
		"/admin/sessions?error=That+is+your+own+session.+Sign+out+instead.")
	wantRedirect(t, admin.do("POST", "/admin/sessions/end", url.Values{"sid": {strconv.FormatInt(aliceID, 10)}}),
		"/admin/sessions?flash=Signed+alice+out+of+that+session.")
	if want := []string{`{"role":"owner","owner_id":3,"user_id":` + strconv.FormatInt(alice.ID, 10) + `,"username":"alice"}`}; !slices.Equal(sent, want) {
		t.Errorf("agent got %q, want %q", sent, want)
	}
	if rec := owner.do("GET", "/dashboard", nil); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Errorf("ended session still works: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	wantRedirect(t, admin.do("POST", "/admin/sessions/end", url.Values{"sid": {strconv.FormatInt(aliceID, 10)}}),
		"/admin/sessions?flash=That+session+has+already+ended.")
	stale, err := h.store.GetSession(ctx, "stale")
	if err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, admin.do("POST", "/admin/sessions/end", url.Values{"sid": {strconv.FormatInt(stale.ID, 10)}}),
		"/admin/sessions?flash=That+session+has+already+ended.")
	if len(sent) != 1 {
		t.Errorf("ending sessions that had ended reached the agent: %q", sent)
	}

	bob := h.user("bob", store.RoleOwner, 4)
	other := h.browser()
	other.login("bob", ownerPassword)
	h.agent.on("session.end", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeForbidden, "admin code required")
	})
	sessions, _ = h.store.ListSessions(ctx)
	for _, se := range sessions {
		if se.UserID == bob.ID {
			rec := admin.do("POST", "/admin/sessions/end", url.Values{"sid": {strconv.FormatInt(se.ID, 10)}})
			if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "/admin/sessions?error=") {
				t.Errorf("refused end = %d %s", rec.Code, rec.Header().Get("Location"))
			}
			if _, err := h.store.GetSessionByID(ctx, se.ID); err != nil {
				t.Errorf("a session the agent refused to end was deleted: %v", err)
			}
		}
	}
}

func TestOwnersHaveNoSessionsPage(t *testing.T) {
	h, b := redirectHarness(t)
	before := len(h.agent.calls)
	for _, r := range []struct{ method, path string }{{"GET", "/admin/sessions"}, {"POST", "/admin/sessions/end"}} {
		if rec := b.do(r.method, r.path, url.Values{"sid": {"1"}}); rec.Code != http.StatusNotFound {
			t.Errorf("owner %s %s = %d, want 404", r.method, r.path, rec.Code)
		}
	}
	for _, c := range h.agent.calls[before:] {
		t.Errorf("a refused page reached the agent: %s", c.Op)
	}
}
