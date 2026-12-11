package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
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
