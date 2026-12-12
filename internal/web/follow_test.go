package web

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

func followHarness(t *testing.T) (*harness, *browser) {
	t.Helper()
	h, b := vhostBrowser(t)
	h.srv.followEvery, h.srv.followFor = time.Millisecond, 60*time.Millisecond
	return h, b
}

func TestLogsPageOffersFollow(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("vhost.log.tail", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostLog{Lines: []string{"GET /"}, Cursor: "42:6"}, nil
	})
	wantBody(t, b.do("GET", "/vhosts/v00006/logs?log=access", nil).Body.String(),
		`<button type="button" class="secondary" data-follow-toggle aria-pressed="false" hidden>Follow</button>`,
		`<section data-follow="/vhosts/v00006/logs/stream?log=access" data-cursor="42:6">`)
}

func TestVhostLogStream(t *testing.T) {
	h, b := followHarness(t)
	var cursors []string
	follow := func(a *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var args ops.VhostLogFollowArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if args.VhostID != "v00006" || args.Log != "access" || a == nil || a.OwnerID != 3 {
			t.Errorf("follow args %+v as %+v", args, a)
		}
		cursors = append(cursors, args.Cursor)
		if len(cursors) == 1 {
			return ops.LogFollow{Lines: []string{"GET /a", "GET /b"}, Cursor: "42:20"}, nil
		}
		if len(cursors) == 2 {
			return ops.LogFollow{Lines: []string{"GET /c"}, Cursor: "43:6", Rotated: true}, nil
		}
		return ops.LogFollow{Lines: []string{}, Cursor: "43:6"}, nil
	}
	h.agent.on("vhost.log.follow.start", follow)
	h.agent.on("vhost.log.follow", follow)
	rec := b.do("GET", "/vhosts/v00006/logs/stream?log=access&cursor=42:6", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	wantBody(t, rec.Body.String(),
		"id: 42:20\nevent: lines\ndata: {\"lines\":[\"GET /a\",\"GET /b\"]}\n\n",
		"id: 43:6\nevent: lines\ndata: {\"lines\":[\"GET /c\"],\"rotated\":true}\n\n",
		"event: end\ndata: \"Stopped following after 15 minutes.\"\n\n")
	if len(cursors) < 3 || cursors[0] != "42:6" || cursors[1] != "42:20" || cursors[2] != "43:6" {
		t.Errorf("cursors = %q", cursors)
	}
	if strings.Count(rec.Body.String(), "event: lines") != 2 {
		t.Errorf("an empty read sent an event:\n%s", rec.Body.String())
	}
	if ops := followOps(h, "vhost.log.follow"); len(ops) < 3 || ops[0] != "vhost.log.follow.start" || slices.Contains(ops[1:], "vhost.log.follow.start") {
		t.Errorf("a stream read with %q; want the start operation first and only", ops)
	}

	cursors = nil
	b.header = http.Header{"Last-Event-Id": {"43:6"}}
	b.do("GET", "/vhosts/v00006/logs/stream?log=access&cursor=42:6", nil)
	b.header = nil
	if len(cursors) == 0 || cursors[0] != "43:6" {
		t.Errorf("a reconnect did not resume from Last-Event-ID: %q", cursors)
	}
	if n := strings.Count(strings.Join(followOps(h, "vhost.log.follow"), " "), ".start"); n != 2 {
		t.Errorf("two streams made %d start reads, want 2", n)
	}

	if rec := b.do("GET", "/vhosts/v00006/logs/stream?log=../x&cursor=0:0", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown log = %d", rec.Code)
	}
}

func TestLogStreamEnds(t *testing.T) {
	h, b := followHarness(t)
	h.agent.on("vhost.log.follow.start", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInvalidArgument, "access.log cannot be read")
	})
	body := b.do("GET", "/vhosts/v00006/logs/stream?log=access&cursor=0:0", nil).Body.String()
	if !strings.HasSuffix(body, "event: failed\ndata: \"access.log cannot be read\"\n\n") || strings.Contains(body, "event: end") {
		t.Errorf("a failed read:\n%s", body)
	}

	h.agent.on("vhost.log.follow.start", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LogFollow{Lines: []string{}, Cursor: "0:0"}, nil
	})
	h.agent.on("vhost.log.follow", func(*api.Actor, string, json.RawMessage) (any, error) {
		if err := h.store.DeleteSession(t.Context(), hashToken(b.cookie)); err != nil {
			t.Error(err)
		}
		return ops.LogFollow{Lines: []string{}, Cursor: "0:0"}, nil
	})
	body = b.do("GET", "/vhosts/v00006/logs/stream?log=access&cursor=0:0", nil).Body.String()
	if !strings.HasSuffix(body, "event: end\ndata: \"Signed out.\"\n\n") {
		t.Errorf("a stream outlived its session:\n%s", body)
	}
}

func TestCronLogStream(t *testing.T) {
	h, b := followHarness(t)
	var got ops.CronLogFollowArgs
	h.agent.on("cron.log.follow.start", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		got = ops.CronLogFollowArgs{}
		if err := json.Unmarshal(raw, &got); err != nil {
			return nil, err
		}
		return ops.LogFollow{Lines: []string{"done"}, Cursor: "s=ab;i=2"}, nil
	})
	h.agent.on("cron.log.follow", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LogFollow{Lines: []string{}, Cursor: "s=ab;i=2"}, nil
	})
	body := b.do("GET", "/vhosts/v00006/cron/4/log/stream?cursor=s%3Dab%3Bi%3D1", nil).Body.String()
	if got.VhostID != "v00006" || got.JobID != 4 || !strings.Contains(body, "id: s=ab;i=2\nevent: lines\ndata: {\"lines\":[\"done\"]}") {
		t.Errorf("args %+v, body:\n%s", got, body)
	}
	if rec := b.do("GET", "/vhosts/v00006/cron/x/log/stream", nil); rec.Code != http.StatusNotFound {
		t.Errorf("a bad job = %d", rec.Code)
	}
}

// followOps lists the agent operations called so far whose names start with prefix.
func followOps(h *harness, prefix string) []string {
	var out []string
	for _, c := range h.agent.calls {
		if strings.HasPrefix(c.Op, prefix) {
			out = append(out, c.Op)
		}
	}
	return out
}

func TestFollowLimit(t *testing.T) {
	var f follows
	for i := range maxFollows {
		if !f.take(7, maxFollows) {
			t.Fatalf("follow %d refused", i+1)
		}
	}
	if f.take(7, maxFollows) {
		t.Error("one follow too many was allowed")
	}
	if !f.take(8, maxFollows) {
		t.Error("another user's follow was refused")
	}
	f.give(7)
	if !f.take(7, maxFollows) {
		t.Error("a freed follow was not given again")
	}
}

func TestDatabasePageOffersFollow(t *testing.T) {
	h, b := databaseHarness(t, ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true}, []string{})
	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerLog{Lines: []string{"started"}, ErrorLogFile: "/var/log/mariadb/mariadb.log", ErrorLogRead: true,
			ErrorLog: []string{"ready for connections."}, ErrorLogCursor: "7:120"}, nil
	})
	body := b.do("GET", "/admin/database", nil).Body.String()
	wantBody(t, body,
		`<button type="button" class="secondary small" data-follow-toggle aria-pressed="false" hidden>Follow</button>`,
		`<a class="button secondary small" href="/admin/database#log">Refresh</a>`,
		`<section id="log" data-follow="/admin/database/log/stream" data-cursor="7:120">`,
		`<h2>Journal</h2>`)
	if i, j := strings.Index(body, `data-follow="/admin/database/log/stream"`), strings.Index(body, "<h2>Journal</h2>"); i < 0 || j < 0 || strings.Contains(body[i:j], "started") {
		t.Error("the journal's lines sit in the followed section")
	}

	h.agent.on("db.server.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerLog{Lines: []string{}, ErrorLogFile: "/var/log/mariadb/mariadb.log"}, nil
	})
	body = b.do("GET", "/admin/database", nil).Body.String()
	if strings.Contains(body, "data-follow") {
		t.Error("an unreadable error log offers Follow")
	}
	wantBody(t, body, `<a class="button secondary small" href="/admin/database#log">Refresh</a>`)
}

func TestDatabaseLogStream(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.srv.followEvery, h.srv.followFor = time.Millisecond, 60*time.Millisecond
	var cursors []string
	follow := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var args ops.DBLogFollowArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		cursors = append(cursors, args.Cursor)
		if len(cursors) == 1 {
			return ops.LogFollow{Lines: []string{"[Warning] Aborted connection"}, Cursor: "7:160"}, nil
		}
		return ops.LogFollow{Lines: []string{}, Cursor: "7:160"}, nil
	}
	h.agent.on("db.server.log.follow.start", follow)
	h.agent.on("db.server.log.follow", follow)
	rec := b.do("GET", "/admin/database/log/stream?cursor=7:120", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	wantBody(t, rec.Body.String(), "id: 7:160\nevent: lines\ndata: {\"lines\":[\"[Warning] Aborted connection\"]}\n\n")
	if len(cursors) < 2 || cursors[0] != "7:120" || cursors[1] != "7:160" {
		t.Errorf("cursors = %q", cursors)
	}
	if ops := followOps(h, "db.server.log.follow"); len(ops) < 2 || ops[0] != "db.server.log.follow.start" || slices.Contains(ops[1:], "db.server.log.follow.start") {
		t.Errorf("a stream read with %q; want the start operation first and only", ops)
	}

	h.user("alice", store.RoleOwner, 3)
	owner := h.browser()
	owner.login("alice", ownerPassword)
	if rec := owner.do("GET", "/admin/database/log/stream?cursor=7:120", nil); rec.Code != http.StatusNotFound {
		t.Errorf("an owner's stream = %d", rec.Code)
	}
}
