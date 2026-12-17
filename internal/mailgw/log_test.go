package mailgw

import (
	"context"
	"net/textproto"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRootReadsASitesMailLog(t *testing.T) {
	ctx := context.Background()
	e := newDeliverEnv(t)
	e.queue(t, "a@example.org")
	e.deliver(t)
	e.now = e.now.Add(time.Minute)
	e.reject = &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}
	e.queue(t, "b@example.org")
	e.deliver(t)
	e.now = e.now.Add(time.Minute)
	e.reject = &textproto.Error{Code: 451, Msg: "4.3.0 try later"}
	e.queue(t, "c@example.org")
	e.deliver(t)
	other := testSite
	other.ID, other.UID = "v00002", 1000000002
	m, err := Prepare(other, nil, msg("From: a@shop.example", "To: d@example.org", "", "hello"), testLimits, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Store.Enqueue(ctx, other, m, e.now); err != nil {
		t.Fatal(err)
	}

	var uid atomic.Uint32
	socket, _ := serve(t, e, &uid, 4)
	page, err := QueryLog(ctx, socket, LogQuery{Site: "v00001", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || len(page.Entries) != 2 {
		t.Fatalf("total %d, %d entries; want 3 and 2", page.Total, len(page.Entries))
	}
	waiting, failed := page.Entries[0], page.Entries[1]
	if waiting.Status != "queued" || waiting.Attempts != 1 || !strings.Contains(waiting.Reason, "try later") ||
		!slices.Equal(waiting.Recipients, []string{"c@example.org"}) || waiting.DoneAt != nil || !waiting.NextTry.After(e.now) {
		t.Errorf("waiting = %+v", waiting)
	}
	if failed.Status != "failed" || !strings.Contains(failed.Reason, "no such user") || failed.DoneAt == nil {
		t.Errorf("failed = %+v", failed)
	}
	page, err = QueryLog(ctx, socket, LogQuery{Site: "v00001", Offset: 2, Limit: 2})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("second page = %+v, %v", page, err)
	}
	if sent := page.Entries[0]; sent.Status != "sent" || sent.Sender != "a@shop.example" || sent.Size == 0 ||
		!sent.QueuedAt.Equal(testNow) || sent.DoneAt == nil || sent.Reason != "" {
		t.Errorf("sent = %+v", sent)
	}
	if page, err := QueryLog(ctx, socket, LogQuery{Site: "v00001", Status: "failed"}); err != nil || page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].Status != "failed" {
		t.Errorf("failed only = %+v, %v", page, err)
	}
	if _, err := QueryLog(ctx, socket, LogQuery{Site: "v00001", Status: "bounced"}); err == nil {
		t.Error("an unknown status was accepted")
	}
	if _, err := QueryLog(ctx, socket, LogQuery{Site: "v00001", Limit: maxLogPage + 1}); err == nil {
		t.Error("a page over the limit was accepted")
	}

	uid.Store(testSite.UID)
	if _, err := QueryLog(ctx, socket, LogQuery{Site: "v00001"}); err == nil || !strings.Contains(err.Error(), "root only") {
		t.Errorf("a site asking for the mail log got %v", err)
	}
	uid.Store(0)
	if _, err := Submit(ctx, socket, nil, strings.NewReader("From: a@shop.example\nTo: x@example.org\n\nhi\n")); err == nil || !strings.Contains(err.Error(), "root sends no mail") {
		t.Errorf("root sending a message got %v", err)
	}
	if n, err := e.g.Store.QueuedFor(ctx, "v00001"); err != nil || n != 1 {
		t.Errorf("queued for v00001 = %d, %v; want only the waiting one", n, err)
	}
}
