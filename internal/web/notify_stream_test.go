package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/web/store"
)

// streamFor runs a notification stream to its end and fails if it does not end on its own.
func streamFor(t *testing.T, b *browser) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- b.do("GET", "/notifications/stream", nil) }()
	select {
	case rec := <-done:
		return rec
	case <-time.After(5 * time.Second):
		t.Fatal("the notification stream did not end")
		return nil
	}
}

func TestNotificationStreamEndsAfterItsLifetime(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	h.srv.notifyCheck, h.srv.notifyFor = time.Hour, 20*time.Millisecond
	if rec := streamFor(t, b); rec.Code != http.StatusOK {
		t.Errorf("status = %d", rec.Code)
	}
}

func TestNotificationStreamEndsWithItsSession(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(h *harness, b *browser, u store.User) error{
		"signed out": func(h *harness, b *browser, _ store.User) error {
			return h.store.DeleteSession(ctx, hashToken(b.cookie))
		},
		"user disabled": func(h *harness, _ *browser, u store.User) error {
			return h.store.SetDisabled(ctx, u.ID, true)
		},
		"impersonation changed": func(h *harness, b *browser, _ store.User) error {
			return h.store.SetImpersonating(ctx, hashToken(b.cookie), 4)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			u := h.user("alice", store.RoleOwner, 3)
			b := h.browser()
			b.login("alice", ownerPassword)
			h.srv.notifyCheck, h.srv.notifyFor = time.Millisecond, time.Hour
			done := make(chan struct{})
			go func() {
				defer close(done)
				b.do("GET", "/notifications/stream", nil)
			}()
			time.Sleep(20 * time.Millisecond)
			if err := end(h, b, u); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the stream outlived its session")
			}
		})
	}
}

func TestStreamSessionExpires(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	se, err := h.store.GetSession(ctx, hashToken(b.cookie))
	if err != nil {
		t.Fatal(err)
	}
	if live, err := h.srv.sessionLive(ctx, se); err != nil || !live {
		t.Fatalf("fresh session: %v %v", live, err)
	}
	h.now = h.now.Add(ownerIdle + time.Second)
	if live, err := h.srv.sessionLive(ctx, se); err != nil || live {
		t.Errorf("idle session: %v %v", live, err)
	}
}

// A stream reconnects by itself, so it must not count as activity: an open tab would otherwise
// keep an idle session alive for good.
func TestNotificationStreamDoesNotKeepTheSessionAlive(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	h.srv.notifyCheck, h.srv.notifyFor = time.Hour, time.Millisecond
	signedIn := h.now
	h.now = h.now.Add(ownerIdle - time.Minute)
	streamFor(t, b)
	se, err := h.store.GetSession(ctx, hashToken(b.cookie))
	if err != nil {
		t.Fatal(err)
	}
	if !se.LastSeen.Equal(signedIn) {
		t.Errorf("last seen %v, want %v", se.LastSeen, signedIn)
	}
	h.now = h.now.Add(2 * time.Minute)
	wantRedirect(t, b.do("GET", "/dashboard", nil), "/login")
}

func TestNotificationStreamsPerUserAreCapped(t *testing.T) {
	h := newHarness(t)
	u := h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	h.srv.notifyCheck, h.srv.notifyFor = time.Hour, time.Millisecond
	for range maxNotifyStreams {
		if !h.srv.notifyStreams.take(u.ID, maxNotifyStreams) {
			t.Fatal("a stream below the cap was refused")
		}
	}
	if rec := streamFor(t, b); rec.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", rec.Code)
	}
	h.srv.notifyStreams.give(u.ID)
	if rec := streamFor(t, b); rec.Code != http.StatusOK {
		t.Errorf("status after one closed = %d", rec.Code)
	}
}
