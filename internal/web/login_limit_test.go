package web

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/auth"
)

// Concurrent sign-ins from one address must not all reach the password check: the limiter
// charges an attempt before the check, so only the first goes ahead.
func TestConcurrentSignInsFromOneAddress(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "owner", 3)
	const n = 8
	bodies := make([]string, n)
	var start, done sync.WaitGroup
	start.Add(1)
	for i := range n {
		done.Add(1)
		go func() {
			defer done.Done()
			form := url.Values{"username": {"alice"}, "password": {"wrong password here"}}
			req := httptest.NewRequestWithContext(context.Background(), "POST", "https://panel.example.com:8443/login", strings.NewReader(form.Encode()))
			req.RemoteAddr = "192.0.2.10:50000"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://panel.example.com:8443")
			rec := httptest.NewRecorder()
			start.Wait()
			h.srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d", rec.Code)
			}
			bodies[i] = rec.Body.String()
		}()
	}
	start.Done()
	done.Wait()
	checked := 0
	for _, b := range bodies {
		if strings.Contains(b, loginFailed) {
			checked++
		}
	}
	if checked != 1 {
		t.Errorf("%d of %d concurrent sign-ins reached the password check, want 1", checked, n)
	}
}

// A right password with the second factor still to come must not clear the account's backoff,
// or someone who knows the password could guess codes from address after address.
func TestRightPasswordKeepsTheSecondFactorBackoff(t *testing.T) {
	h := newHarness(t)
	u := h.user("alice", "owner", 3)
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPSecret(context.Background(), u.ID, secret); err != nil {
		t.Fatal(err)
	}
	guess := func(addr string) {
		t.Helper()
		b := h.browser()
		b.addr = addr
		wantRedirect(t, b.login("alice", ownerPassword), "/login/totp")
		if rec := b.do("POST", "/login/totp", url.Values{"code": {"000000"}}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code from %s: status %d", addr, rec.Code)
		}
	}
	guess("198.51.100.1")
	h.now = h.now.Add(time.Second)
	guess("198.51.100.2")
	h.now = h.now.Add(time.Second)

	b := h.browser()
	b.addr = "198.51.100.3"
	if rec := b.login("alice", ownerPassword); !strings.Contains(rec.Body.String(), "Too many failed attempts") {
		t.Errorf("third address one second after the second wrong code: status %d", rec.Code)
	}
	h.now = h.now.Add(time.Second)
	wantRedirect(t, b.login("alice", ownerPassword), "/login/totp")
	wantRedirect(t, b.do("POST", "/login/totp", url.Values{"code": {auth.TOTPCode(secret, auth.TOTPStep(h.now))}}), "/dashboard")
}

// An IPv6 client usually holds a whole /64, so the address limit counts the /64, not each
// address in it; IPv4 addresses, mapped ones included, count one by one.
func TestSignInLimitCountsAnIPv6Network(t *testing.T) {
	for _, c := range []struct{ a, b, wantA, wantB string }{
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", "ip:2001:db8:1:2::/64", "ip:2001:db8:1:2::/64"},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", "ip:2001:db8:1:2::/64", "ip:2001:db8:1:3::/64"},
		{"192.0.2.10", "192.0.2.11", "ip:192.0.2.10", "ip:192.0.2.11"},
		{"::ffff:192.0.2.10", "192.0.2.10", "ip:192.0.2.10", "ip:192.0.2.10"},
	} {
		for addr, want := range map[string]string{c.a: c.wantA, c.b: c.wantB} {
			r := httptest.NewRequestWithContext(context.Background(), "POST", "/login", nil)
			r.RemoteAddr = net.JoinHostPort(addr, "50000")
			if got := limitAddress(r); got != want {
				t.Errorf("limitAddress(%s) = %s, want %s", addr, got, want)
			}
		}
	}

	h := newHarness(t)
	h.user("alice", "owner", 3)
	h.user("bob", "owner", 3)
	guess := func(addr, user string) string {
		b := h.browser()
		b.addr = addr
		return b.login(user, "wrong password here").Body.String()
	}
	guess("2001:db8:1:2::1", "alice")
	if body := guess("2001:db8:1:2::99", "bob"); !strings.Contains(body, "Too many failed attempts") {
		t.Error("another address in the same /64 guessed at once")
	}
	if body := guess("2001:db8:1:3::1", "bob"); strings.Contains(body, "Too many failed attempts") {
		t.Error("another /64 was held up")
	}
}

// Each failed sign-in, by password or by second factor, logs the client's address in the line
// the fail2ban filter matches; keep the two in step.
func TestFailedSignInsAreLoggedForFail2ban(t *testing.T) {
	h := newHarness(t)
	var logs bytes.Buffer
	h.srv.log = slog.New(slog.NewJSONHandler(&logs, nil))
	u := h.user("alice", "owner", 3)
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetTOTPSecret(context.Background(), u.ID, secret); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.addr = "198.51.100.7"
	b.login("alice", "wrong password here")
	h.now = h.now.Add(time.Minute)
	wantRedirect(t, b.login("alice", ownerPassword), "/login/totp")
	b.do("POST", "/login/totp", url.Values{"code": {"000000"}})
	if n := strings.Count(logs.String(), `"msg":"sign-in failed","ip":"198.51.100.7"`); n != 2 {
		t.Errorf("%d failure lines in:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "wrong password here") {
		t.Error("the log holds the password")
	}
}
