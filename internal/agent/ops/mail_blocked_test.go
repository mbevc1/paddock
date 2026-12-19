package ops

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

func journalLine(cursor string, at time.Time, msg string) string {
	return `{"__CURSOR":"` + cursor + `","__REALTIME_TIMESTAMP":"` + strconv.FormatInt(at.UnixMicro(), 10) + `","MESSAGE":"` + msg + `"}`
}

func TestReadMailBlocked(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	at := e.now.Add(-time.Minute)
	line := func(cursor, uid, dst string) string {
		return journalLine(cursor, at, "paddock-smtp-blocked: IN= OUT=enp1s0 SRC=192.0.2.10 DST="+dst+
			" LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=24678 DF PROTO=TCP SPT=40312 DPT=25 WINDOW=64240 RES=0x00 SYN URGP=0 UID="+uid+" GID="+uid)
	}
	out := strings.Join([]string{
		line("s=a;i=1", "1000000001", "142.251.127.27"),
		line("s=a;i=2", "1000100003", "198.51.100.9"),
		line("s=a;i=3", "1000000001", "not-an-address"),
		line("s=a;i=4", "48", "203.0.113.5"),
		`{"__CURSOR":"s=a;i=5","__REALTIME_TIMESTAMP":"1","MESSAGE":[1,2,3]}`,
	}, "\n") + "\n"
	e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Return(system.Result{Stdout: []byte(out)}, nil).Times(1)
	mark := len(e.run.Calls())
	if err := ReadMailBlocked(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	first := strings.Join(e.run.Calls()[mark].Argv, " ")
	if !strings.Contains(first, "--grep=^paddock-smtp-blocked: ") || !strings.Contains(first, "--lines=1000") || strings.Contains(first, "--after-cursor") {
		t.Errorf("first read = %s", first)
	}
	if c, _ := e.store.MailBlockedCursor(ctx); c != "s=a;i=5" {
		t.Errorf("cursor = %q", c)
	}

	var v MailBlockedView
	if err := web.Call(ctx, "vhost.mail.blocked", owner, "", VhostIDArgs{VhostID: "v00001"}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Total != 1 || len(v.Attempts) != 1 || v.Attempts[0].Address != "142.251.127.27" || v.Attempts[0].Port != 25 ||
		!v.Attempts[0].At.Equal(at.Truncate(time.Microsecond)) || v.Days != 30 {
		t.Errorf("v00001's blocked attempts = %+v", v)
	}
	if _, total, _ := e.store.MailBlockedFor(ctx, 1_000_100_003, 10); total != 1 {
		t.Errorf("the owner account's attempts = %d, want 1", total)
	}
	if _, total, _ := e.store.MailBlockedFor(ctx, 48, 10); total != 0 {
		t.Error("a UID outside the vhost and owner account ranges was recorded")
	}

	// Nothing new: journalctl exits 1 without a word, and the cursor stays.
	e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Return(system.Result{ExitCode: 1}, &system.ExitError{Program: "journalctl", ExitCode: 1}).Times(1)
	mark = len(e.run.Calls())
	if err := ReadMailBlocked(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if next := strings.Join(e.run.Calls()[mark].Argv, " "); !strings.Contains(next, "--after-cursor=s=a;i=5") || strings.Contains(next, "--lines") {
		t.Errorf("next read = %s", next)
	}
	if c, _ := e.store.MailBlockedCursor(ctx); c != "s=a;i=5" {
		t.Errorf("cursor after nothing new = %q", c)
	}
	// A cursor journalctl cannot seek to: the newest lines are read again, and what was stored
	// already is not counted twice.
	e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Fail("Failed to seek to cursor: Invalid argument").Times(1)
	e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Return(system.Result{Stdout: []byte(out)}, nil).Times(1)
	mark = len(e.run.Calls())
	if err := ReadMailBlocked(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if calls := e.run.Calls()[mark:]; len(calls) != 2 || !strings.Contains(strings.Join(calls[1].Argv, " "), "--lines=1000") {
		t.Errorf("reads after a bad cursor = %d", len(calls))
	}
	if _, total, _ := e.store.MailBlockedFor(ctx, 1_000_000_001, 10); total != 1 {
		t.Errorf("v00001's attempts after reading them again = %d, want 1", total)
	}
	e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Fail("Failed to open journal").Times(2)
	if err := ReadMailBlocked(ctx, e.store, e.host); err == nil {
		t.Error("a journal that cannot be read raised no error")
	}

	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "vhost.mail.blocked", other, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}

func TestOwnerAccountMailBlockedAlertsAdmins(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	read := func(cursor string, at time.Time, uid string) {
		t.Helper()
		out := journalLine(cursor, at, "paddock-smtp-blocked: IN= OUT=enp1s0 SRC=192.0.2.10 DST=198.51.100.9 PROTO=TCP SPT=40312 DPT=25 UID="+uid+" GID="+uid) + "\n"
		e.run.On("/usr/bin/journalctl", "_TRANSPORT=kernel").Return(system.Result{Stdout: []byte(out)}, nil).Times(1)
		if err := ReadMailBlocked(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	alerts := func() []state.Event {
		t.Helper()
		events, err := e.store.ListEvents(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []state.Event
		for _, ev := range events {
			if ev.Kind == state.EventMailOwnerBlocked {
				out = append(out, ev)
			}
		}
		return out
	}

	read("s=b;i=1", e.now.Add(-time.Minute), "1000000001")
	if got := alerts(); len(got) != 0 {
		t.Errorf("a site's attempt raised %+v; its mail log shows it", got)
	}
	read("s=b;i=2", e.now.Add(-time.Minute), "1000100001")
	got := alerts()
	if len(got) != 1 || got[0].OwnerID != 0 || !strings.Contains(got[0].Message, "owner account o00001 (acme)") ||
		!strings.Contains(got[0].Message, "port 25") {
		t.Fatalf("alerts after an owner account's attempt = %+v; want one, for admins only", got)
	}
	read("s=b;i=3", e.now, "1000100001")
	if got := alerts(); len(got) != 1 {
		t.Errorf("a second attempt within a day raised %d alerts, want the first only", len(got))
	}
	e.now = e.now.Add(25 * time.Hour)
	read("s=b;i=4", e.now, "1000100001")
	if got := alerts(); len(got) != 2 {
		t.Errorf("an attempt a day later raised %d alerts in all, want 2", len(got))
	}
}
