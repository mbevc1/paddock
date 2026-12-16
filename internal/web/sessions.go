package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/web/store"
)

// maxBrowserLen is how much of a session's user agent the list shows; the rest is in its title.
const maxBrowserLen = 60

// SessionsData is the admin list of signed-in panel users.
type SessionsData struct {
	Sessions []SessionRow
	// OwnerIdle, AdminIdle and Lifetime are the session limits, in minutes and hours.
	OwnerIdle, AdminIdle, Lifetime int
}

// SessionRow is one live panel session.
type SessionRow struct {
	ID         int64
	User       store.User
	OwnerName  string
	ActingAs   string
	IP         string
	Browser    string
	UserAgent  string
	SignedIn   time.Time
	LastActive time.Time
	MFAPending bool
	Current    bool
}

func (s *Server) sessionRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/sessions", Perm: PermServer, Handler: s.sessionsPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/sessions/end", Perm: PermServer, Handler: s.endSession})
}

func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sessions, err := s.store.ListSessions(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.store.ListUsers(ctx, 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	byID := make(map[int64]store.User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	// Names only label the rows, so the list still shows when the agent cannot name owners.
	names := map[int64]string{}
	var owners []ops.OwnerView
	if err := s.adminCall(r, "owner.list", struct{}{}, &owners); err == nil {
		for _, o := range owners {
			names[o.ID] = o.Name
		}
	}
	ownerName := func(id int64) string {
		if n := names[id]; n != "" {
			return n
		}
		return "owner " + strconv.FormatInt(id, 10)
	}
	me := identityFrom(r).Session.TokenHash
	d := SessionsData{OwnerIdle: int(ownerIdle.Minutes()), AdminIdle: int(adminIdle.Minutes()), Lifetime: int(absoluteLife.Hours())}
	for _, se := range sessions {
		u, ok := byID[se.UserID]
		if !ok || s.expired(se, u) {
			continue
		}
		row := SessionRow{ID: se.ID, User: u, IP: se.IP, UserAgent: se.UserAgent, Browser: se.UserAgent,
			SignedIn: se.CreatedAt, LastActive: se.LastSeen, MFAPending: se.MFAAt.IsZero(), Current: se.TokenHash == me}
		if b := []rune(se.UserAgent); len(b) > maxBrowserLen {
			row.Browser = string(b[:maxBrowserLen]) + "…"
		}
		if u.Role == store.RoleOwner {
			row.OwnerName = ownerName(u.OwnerID)
		}
		if se.Impersonating != 0 {
			row.ActingAs = ownerName(se.Impersonating)
		}
		d.Sessions = append(d.Sessions, row)
	}
	s.render(w, r, http.StatusOK, "sessions.html", Page{Title: "Sessions", Data: d})
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/sessions"
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PostFormValue("sid"), 10, 64)
	if err != nil || id <= 0 {
		redirectError(w, r, back, "Choose a session to end.")
		return
	}
	se, err := s.store.GetSessionByID(ctx, id)
	var u store.User
	if err == nil {
		u, err = s.store.GetUser(ctx, se.UserID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	if err != nil || s.expired(se, u) {
		redirectFlash(w, r, back, "That session has already ended.")
		return
	}
	if se.TokenHash == identityFrom(r).Session.TokenHash {
		redirectError(w, r, back, "That is your own session. Sign out instead.")
		return
	}
	args := ops.SessionEndArgs{Role: string(u.Role), UserID: u.ID, Username: u.Username}
	if u.Role == store.RoleOwner {
		args.OwnerID = u.OwnerID
	}
	if err := s.adminCall(r, "session.end", args, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	if err := s.store.DeleteSession(ctx, se.TokenHash); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirectFlash(w, r, back, "Signed "+u.Username+" out of that session.")
}
