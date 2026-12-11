package web

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A client that sends its body slowly is cut off once bodyTimeout passes, instead of holding
// the connection for ever, whatever the body's type.
func TestSlowBodyIsCutOff(t *testing.T) {
	for _, contentType := range []string{"application/x-www-form-urlencoded", "text/plain"} {
		t.Run(contentType, func(t *testing.T) {
			h := newHarness(t)
			h.srv.bodyTimeout = 300 * time.Millisecond
			ts := httptest.NewServer(h.srv.Handler())
			t.Cleanup(ts.Close)
			var d net.Dialer
			conn, err := d.DialContext(context.Background(), "tcp", ts.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			start := time.Now()
			_, err = io.WriteString(conn, "POST /login HTTP/1.1\r\nHost: panel.example.com:8443\r\nOrigin: https://panel.example.com:8443\r\n"+
				"Content-Type: "+contentType+"\r\nContent-Length: 100\r\n\r\nusername=al")
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("no answer to a stalled body within 5 s: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || time.Since(start) > 3*time.Second {
				t.Errorf("stalled body: status %d after %s", resp.StatusCode, time.Since(start))
			}
		})
	}
}

// A handler that runs past the body deadline, as a download does, keeps its request context.
func TestFormDeadlineEndsBeforeTheHandler(t *testing.T) {
	h := newHarness(t)
	h.srv.bodyTimeout = 200 * time.Millisecond
	rt := &Router{guard: h.srv.guard}
	rt.Handle(Route{Method: "POST", Pattern: "/slow", Perm: PermPublic, Handler: func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			_, _ = io.WriteString(w, "canceled")
		case <-time.After(time.Second):
			_, _ = io.WriteString(w, "done "+r.PostFormValue("a"))
		}
	}})
	handler, err := rt.Build()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/slow", strings.NewReader("a=1"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://panel.example.com:8443")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "done 1" {
		t.Errorf("a handler running past the form deadline answered %q", body)
	}
}

// The plain-HTTP listener only redirects, so no connection to it may stay open for long.
func TestRedirectServerTimesOut(t *testing.T) {
	srv := redirectServer(":8080", "https://panel.example.com:8443")
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Errorf("redirect server timeouts: header %s, read %s, write %s, idle %s",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}
