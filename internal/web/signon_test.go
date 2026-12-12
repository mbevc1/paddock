package web

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestSignonsAreSingleUseAndShortLived(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := newSignons(func() time.Time { return now })
	token, err := s.add(ops.PMALogin{User: "pma_0a1b2c3d4e5f", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != tokenLen {
		t.Fatalf("token %q has length %d", token, len(token))
	}
	if v, ok := s.redeem(token); !ok || v.user != "pma_0a1b2c3d4e5f" || v.password != "secret" {
		t.Errorf("redeem = %+v, %v", v, ok)
	}
	if _, ok := s.redeem(token); ok {
		t.Error("a token was redeemed twice")
	}
	late, _ := s.add(ops.PMALogin{User: "pma_late", Password: "x"})
	now = now.Add(signonTTL)
	if _, ok := s.redeem(late); ok {
		t.Error("an expired token was redeemed")
	}
	stale, _ := s.add(ops.PMALogin{User: "pma_stale", Password: "x"})
	now = now.Add(time.Hour)
	if _, err := s.add(ops.PMALogin{User: "pma_new", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, kept := s.m[stale]; kept {
		t.Error("an expired token was kept")
	}
}

// signonSocket serves sign-on on a socket in a temp dir for peers running as uid.
func signonSocket(t *testing.T, h *harness, uid uint32) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "signon")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenSignon(path); err == nil {
		t.Fatal("ListenSignon replaced a regular file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stale, err := ListenSignon(path)
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	ln, err := ListenSignon(path)
	if err != nil {
		t.Fatalf("replacing a stale socket: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o666 {
		t.Errorf("socket mode: %v %v", fi, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.ServeSignon(ctx, ln, uid) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return path
}

func ask(t *testing.T, path, line string) map[string]string {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The server closes a refused peer's connection at once, which can beat this write.
	if _, err := conn.Write([]byte(line)); err != nil {
		return nil
	}
	reply := map[string]string{}
	raw, err := bufio.NewReader(conn).ReadBytes('\n')
	if len(raw) == 0 {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestServeSignon(t *testing.T) {
	h := newHarness(t)
	path := signonSocket(t, h, uint32(os.Getuid())) // #nosec G115 -- a UID fits in uint32.
	token, err := h.srv.signons.add(ops.PMALogin{User: "pma_0a1b2c3d4e5f", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if got := ask(t, path, token+"\n"); got["user"] != "pma_0a1b2c3d4e5f" || got["password"] != "secret" {
		t.Errorf("reply = %v", got)
	}
	if got := ask(t, path, token+"\n"); len(got) != 0 {
		t.Errorf("second reply = %v", got)
	}
	if got := ask(t, path, "short\n"); got != nil {
		t.Errorf("malformed token answered %v", got)
	}
}

func TestServeSignonRefusesOtherUsers(t *testing.T) {
	h := newHarness(t)
	path := signonSocket(t, h, uint32(os.Getuid())+1) // #nosec G115 -- a UID fits in uint32.
	token, err := h.srv.signons.add(ops.PMALogin{User: "pma_0a1b2c3d4e5f", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if got := ask(t, path, token+"\n"); got != nil {
		t.Errorf("another user got %v", got)
	}
	if _, ok := h.srv.signons.redeem(token); !ok {
		t.Error("a refused peer used up the token")
	}
}

func TestOpenPMA(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("pma.available", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.PMAAvailable{Enabled: true, Hostname: "db.panel.example.com"}, nil
	})
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `<form method="post" action="/vhosts/v00006/phpmyadmin" target="_blank" class="inline">`,
		`Signs you in to db.panel.example.com for two hours, with this vhost's databases only.`)

	var asked string
	h.agent.on("pma.login", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		asked = string(raw)
		return ops.PMALogin{User: "pma_0a1b2c3d4e5f", Password: "secret", Hostname: "db.panel.example.com"}, nil
	})
	rec := b.do("POST", "/vhosts/v00006/phpmyadmin", url.Values{})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("open = %d, %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if asked != `{"vhost_id":"v00006"}` {
		t.Errorf("asked %s", asked)
	}
	// Under the panel's usual same-origin policy a browser posts the token with Origin: null,
	// which the sign-on script refuses.
	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin" {
		t.Errorf("Referrer-Policy = %q, want strict-origin", got)
	}
	page := rec.Body.String()
	m := regexp.MustCompile(`<form method="post" action="https://db.panel.example.com/paddock-signon.php" data-autosubmit>\s*<input type="hidden" name="token" value="([A-Za-z0-9_-]{43})">`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("handoff page:\n%s", page)
	}
	if strings.Contains(page, "secret") {
		t.Error("the handoff page shows the password")
	}
	if v, ok := h.srv.signons.redeem(m[1]); !ok || v.password != "secret" {
		t.Errorf("token redeems to %+v, %v", v, ok)
	}
}

func TestOpenPMAHiddenWhenDisabled(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("pma.available", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.PMAAvailable{}, nil })
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); strings.Contains(body, "/phpmyadmin") {
		t.Error("the vhost page offers phpMyAdmin while it is disabled")
	}
}
