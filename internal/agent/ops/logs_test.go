package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func TestVhostLogTail(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)

	var got VhostLog
	if err := web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "error"}, &got); err != nil ||
		len(got.Lines) != 0 || got.Truncated {
		t.Errorf("missing log = %+v, %v", got, err)
	}

	p := filepath.Join(e.root, BaseWWW, "v00001/logs/error.log")
	if err := os.WriteFile(p, []byte("PHP Warning\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The test process cannot own the file as the vhost user, so the agent refuses it.
	wantCode(t, web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "error"}, nil), api.CodeInvalidArgument)

	wantCode(t, web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "../../etc/shadow"}, nil), api.CodeInvalidArgument)
	wantCode(t, web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "access", Lines: maxLogLines + 1}, nil), api.CodeInvalidArgument)

	other, err := e.store.CreateOwner(ctx, "other", state.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: other.ID}
	wantCode(t, web.Call(ctx, "vhost.log.tail", stranger, "", VhostLogArgs{VhostID: "v00001", Log: "error"}, nil), api.CodeNotFound)
}

func TestVhostLogFollow(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	var tail VhostLog
	if err := web.Call(ctx, "vhost.log.tail", owner, "", VhostLogArgs{VhostID: "v00001", Log: "access"}, &tail); err != nil || tail.Cursor != "0:0" {
		t.Fatalf("tail of a missing log = %+v, %v", tail, err)
	}
	audited, err := e.store.CountAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got LogFollow
	follow := VhostLogFollowArgs{VhostID: "v00001", Log: "access", Cursor: tail.Cursor}
	if err := web.Call(ctx, "vhost.log.follow", owner, "", follow, &got); err != nil || len(got.Lines) != 0 || got.Cursor != "0:0" || got.Rotated {
		t.Errorf("follow of a missing log = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "x", "1:-2", "1:2:3", "-1:0"} {
		follow.Cursor = bad
		wantCode(t, web.Call(ctx, "vhost.log.follow", owner, "", follow, nil), api.CodeInvalidArgument)
	}
	follow.Cursor = "0:0"
	wantCode(t, web.Call(ctx, "vhost.log.follow", owner, "", VhostLogFollowArgs{VhostID: "v00001", Log: "../x", Cursor: "0:0"}, nil), api.CodeInvalidArgument)
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "vhost.log.follow", stranger, "", follow, nil), api.CodeNotFound)

	// The test process cannot own the file as the vhost user, so the agent refuses it.
	if err := os.WriteFile(filepath.Join(e.root, BaseWWW, "v00001/logs/access.log"), []byte("GET /\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "vhost.log.follow", owner, "", follow, nil), api.CodeInvalidArgument)
	if n, err := e.store.CountAudit(ctx); err != nil || n != audited {
		t.Errorf("follow left %d audit entries, %v", n-audited, err)
	}
}

func TestLogLines(t *testing.T) {
	lines, cut := logLines([]byte("a\nb\nc\n"), false, 2)
	if len(lines) != 2 || lines[0] != "b" || lines[1] != "c" || !cut {
		t.Errorf("last two = %q, %v", lines, cut)
	}
	if lines, cut := logLines([]byte("a\nb"), false, 5); len(lines) != 2 || lines[1] != "b" || cut {
		t.Errorf("no trailing newline = %q, %v", lines, cut)
	}
	if lines, cut := logLines(nil, false, 5); len(lines) != 0 || cut {
		t.Errorf("empty = %q, %v", lines, cut)
	}
}
