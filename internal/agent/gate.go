package agent

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
	"github.com/mbevc1/paddock/internal/state"
)

// AdminWindow is how long an admin may run admin operations after a verified code.
const AdminWindow = 10 * time.Minute

// MaxRootWindow caps an admin window that root opens without a code.
const MaxRootWindow = 24 * time.Hour

// Wrong admin codes make the gate wait before it checks another code for that admin: a second
// after the first, doubling to codeWaitMax, as the panel does for sign-ins.
const (
	codeWaitStart = time.Second
	codeWaitMax   = 15 * time.Minute
)

// TOTPGate authorizes admin operations against the admins in state.db. A user is an admin
// only if state.db says so, whatever role the web process claims.
type TOTPGate struct {
	Store *state.Store
	// Now defaults to time.Now.
	Now func() time.Time

	// mu makes checks of codes one at a time, so concurrent guesses all meet the wait.
	mu     sync.Mutex
	misses map[int64]codeMisses
}

type codeMisses struct {
	count int
	until time.Time
}

func (g *TOTPGate) now() time.Time {
	if g.Now == nil {
		return time.Now()
	}
	return g.Now()
}

func (g *TOTPGate) admin(ctx context.Context, userID int64) (state.Admin, error) {
	a, err := g.Store.GetAdmin(ctx, userID)
	if errors.Is(err, state.ErrNotFound) {
		return state.Admin{}, api.Errorf(api.CodeForbidden, "user %d is not an admin", userID)
	}
	if err == nil && a.Disabled {
		return state.Admin{}, api.Errorf(api.CodeForbidden, "admin %d is disabled", userID)
	}
	return a, err
}

// rootAdmin looks an admin up for a root CLI command, which reports an unknown one as such.
func (g *TOTPGate) rootAdmin(ctx context.Context, userID int64) (state.Admin, error) {
	a, err := g.Store.GetAdmin(ctx, userID)
	if errors.Is(err, state.ErrNotFound) {
		return state.Admin{}, api.Errorf(api.CodeNotFound, "admin %d not found", userID)
	}
	return a, err
}

// Verify checks an admin's code, rejects a code from an already used step, and opens the
// admin window. It returns the window's end.
func (g *TOTPGate) Verify(ctx context.Context, userID int64, code string) (time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, err := g.admin(ctx, userID)
	if err != nil {
		return time.Time{}, err
	}
	now := g.now()
	if m := g.misses[userID]; now.Before(m.until) {
		return time.Time{}, api.Errorf(api.CodeTOTPInvalid, "too many wrong codes; try again in %s", m.until.Sub(now).Round(time.Second))
	}
	step, ok := auth.VerifyTOTP(a.TOTPSecret, code, now)
	if !ok {
		if g.misses == nil {
			g.misses = map[int64]codeMisses{}
		}
		m := g.misses[userID]
		m.count++
		m.until = now.Add(min(codeWaitStart<<min(m.count-1, 20), codeWaitMax))
		g.misses[userID] = m
		return time.Time{}, api.Errorf(api.CodeTOTPInvalid, "code rejected")
	}
	fresh, err := g.Store.UseTOTPStep(ctx, userID, step)
	if err != nil {
		return time.Time{}, err
	}
	if !fresh {
		return time.Time{}, api.Errorf(api.CodeTOTPInvalid, "code already used")
	}
	delete(g.misses, userID)
	until := now.Add(AdminWindow)
	if err := g.Store.OpenAdminWindow(ctx, userID, until); err != nil {
		return time.Time{}, err
	}
	return until, nil
}

// OpenWindow opens an admin's window for d without a code, on root's authority.
func (g *TOTPGate) OpenWindow(ctx context.Context, userID int64, d time.Duration) (time.Time, error) {
	if d <= 0 || d > MaxRootWindow {
		return time.Time{}, api.Errorf(api.CodeInvalidArgument, "window must be longer than 0 and at most %s", MaxRootWindow)
	}
	a, err := g.rootAdmin(ctx, userID)
	if err != nil {
		return time.Time{}, err
	}
	if a.Disabled {
		return time.Time{}, api.Errorf(api.CodeConflict, "admin %d is disabled; enable them first", userID)
	}
	until := g.now().Add(d)
	return until, g.Store.OpenAdminWindow(ctx, userID, until)
}

// CloseWindow ends an admin's window, so the next admin operation needs a code.
func (g *TOTPGate) CloseWindow(ctx context.Context, userID int64) error {
	if _, err := g.rootAdmin(ctx, userID); err != nil {
		return err
	}
	return g.Store.CloseAdminWindow(ctx, userID)
}

// Known implements AdminGate: the actor must be an enabled admin.
func (g *TOTPGate) Known(ctx context.Context, actor *api.Actor) error {
	if actor == nil || actor.Role != api.RoleAdmin {
		return api.Errorf(api.CodeForbidden, "admin operations need an admin")
	}
	_, err := g.admin(ctx, actor.UserID)
	return err
}

// Authorize implements AdminGate: a given code must verify; without one, the admin's window
// must still be open.
func (g *TOTPGate) Authorize(ctx context.Context, actor *api.Actor, code string) error {
	if actor == nil || actor.Role != api.RoleAdmin {
		return api.Errorf(api.CodeForbidden, "admin operations need an admin")
	}
	if code != "" {
		_, err := g.Verify(ctx, actor.UserID, code)
		return err
	}
	a, err := g.admin(ctx, actor.UserID)
	if err != nil {
		return err
	}
	if g.now().Before(a.WindowUntil) {
		return nil
	}
	return api.Errorf(api.CodeTOTPRequired, "admin code required")
}
