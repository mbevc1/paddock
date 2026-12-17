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

func TestRootReadsTheSummary(t *testing.T) {
	ctx := context.Background()
	e := newDeliverEnv(t)
	e.cfg.Owners[0].PerHour = 2
	quiet := testSite
	quiet.ID, quiet.UID, quiet.OwnerID = "v00003", 1000000003, 5
	e.cfg.Sites = append(e.cfg.Sites, quiet)
	e.cfg.Owners = append(e.cfg.Owners, Owner{ID: 5, PerHour: 100, PerDay: 500})
	qm, err := Prepare(quiet, nil, msg("From: a@shop.example", "To: q@example.org", "", "hello"), testLimits, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Store.Enqueue(ctx, quiet, qm, e.now); err != nil {
		t.Fatal(err)
	}
	e.queue(t, "a@example.org")
	e.deliver(t)
	e.reject = &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}
	e.queue(t, "b@example.org")
	e.deliver(t)
	e.reject = &textproto.Error{Code: 451, Msg: "4.3.0 try later"}
	e.queue(t, "c@example.org")
	e.deliver(t)
	e.reject = nil
	e.cfg.Owners[0].PerHour = 1
	e.queue(t, "d@example.org")
	e.deliver(t)
	other := testSite
	other.ID, other.UID, other.OwnerID = "v00002", 1000000002, 4
	m, err := Prepare(other, nil, msg("From: a@shop.example", "To: z@example.org", "", "hello"), testLimits, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Store.Enqueue(ctx, other, m, e.now); err != nil {
		t.Fatal(err)
	}

	var uid atomic.Uint32
	socket, _ := serve(t, e, &uid, 4)
	sum, err := QuerySummary(ctx, socket, SummaryQuery{Since: testNow.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	want := []SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 2, Held: 1, Sent: 1, Failed: 1}, {Site: "v00002", OwnerID: 4, Queued: 1}, {Site: "v00003", OwnerID: 5, Sent: 1}}
	if !slices.Equal(sum.Sites, want) {
		t.Errorf("sites = %+v, want %+v", sum.Sites, want)
	}
	if !sum.Relay.OKAt.Equal(testNow) || sum.Relay.Error != "" {
		t.Errorf("relay = %+v; a refused message says nothing about the relay", sum.Relay)
	}
	later, err := QuerySummary(ctx, socket, SummaryQuery{Since: testNow.Add(time.Hour), Site: "v00001"})
	if err != nil || !slices.Equal(later.Sites, []SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 2, Held: 1}}) {
		t.Errorf("one site since later = %+v, %v", later.Sites, err)
	}
	later, err = QuerySummary(ctx, socket, SummaryQuery{Since: testNow.Add(time.Hour)})
	if err != nil || !slices.Equal(later.Sites, []SiteSummary{{Site: "v00001", OwnerID: 3, Queued: 2, Held: 1}, {Site: "v00002", OwnerID: 4, Queued: 1}}) {
		t.Errorf("since later = %+v, %v; a site with only older messages is left out", later.Sites, err)
	}
	uid.Store(testSite.UID)
	if _, err := QuerySummary(ctx, socket, SummaryQuery{}); err == nil || !strings.Contains(err.Error(), "root only") {
		t.Errorf("a site asking for the summary got %v", err)
	}
}
