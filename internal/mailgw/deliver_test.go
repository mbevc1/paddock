package mailgw

import (
	"context"
	"errors"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/mailer"
)

type sent struct {
	relay mailer.Relay
	from  string
	to    []string
	data  string
}

// deliverEnv is a gateway on a temporary database whose relay records what it is sent.
type deliverEnv struct {
	g      *Gateway
	cfg    Config
	now    time.Time
	sent   []sent
	reject error
}

func newDeliverEnv(t *testing.T) *deliverEnv {
	t.Helper()
	ctx := context.Background()
	store, err := OpenStore(ctx, filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	e := &deliverEnv{now: testNow, cfg: Config{
		Relay:  &Relay{Host: "smtp.example.net", Port: 587, TLS: "starttls", Username: "apikey", Password: "pw", HeloName: "panel.example.com"},
		Sites:  []Site{testSite},
		Owners: []Owner{{ID: 3, PerHour: 100, PerDay: 500}},
		Limits: testLimits,
	}}
	e.g = &Gateway{Store: store, Config: func() Config { return e.cfg }, Now: func() time.Time { return e.now },
		Send: func(_ context.Context, r mailer.Relay, from string, to []string, data []byte) error {
			if e.reject != nil {
				return e.reject
			}
			e.sent = append(e.sent, sent{r, from, to, string(data)})
			return nil
		}}
	return e
}

func (e *deliverEnv) queue(t *testing.T, to string) int64 {
	t.Helper()
	m, err := Prepare(testSite, nil, msg("From: a@shop.example", "To: "+to, "", "hello"), testLimits, e.now)
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.g.Store.Enqueue(context.Background(), testSite, m, e.now)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *deliverEnv) deliver(t *testing.T) {
	t.Helper()
	if err := e.g.Deliver(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (e *deliverEnv) waiting(t *testing.T) int {
	t.Helper()
	n, err := e.g.Store.QueuedFor(context.Background(), testSite.ID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *deliverEnv) row(t *testing.T, id int64) (status, reason string, attempts int, hasData bool) {
	t.Helper()
	var data []byte
	if err := e.g.Store.db.QueryRowContext(context.Background(), `SELECT status, reason, attempts, data FROM messages WHERE id = ?`, id).Scan(&status, &reason, &attempts, &data); err != nil {
		t.Fatal(err)
	}
	return status, reason, attempts, data != nil
}

func TestDeliverSendsThroughTheRelay(t *testing.T) {
	e := newDeliverEnv(t)
	id := e.queue(t, "x@example.org")
	e.deliver(t)
	if len(e.sent) != 1 || e.sent[0].from != "a@shop.example" || e.sent[0].to[0] != "x@example.org" || !strings.Contains(e.sent[0].data, "hello") {
		t.Fatalf("sent %+v", e.sent)
	}
	r := e.sent[0].relay
	if r.Host != "smtp.example.net" || r.Port != 587 || r.TLS != "starttls" || r.Username != "apikey" || r.Password != "pw" || r.HeloName != "panel.example.com" {
		t.Errorf("relay %+v", r)
	}
	if status, _, attempts, hasData := e.row(t, id); status != "sent" || attempts != 1 || hasData {
		t.Errorf("after sending: %s, %d attempts, body kept %v", status, attempts, hasData)
	}
	e.deliver(t)
	if len(e.sent) != 1 {
		t.Error("a sent message was sent again")
	}
}

func TestDeliverWaitsForARelay(t *testing.T) {
	e := newDeliverEnv(t)
	e.cfg.Relay = nil
	e.queue(t, "x@example.org")
	e.deliver(t)
	if len(e.sent) != 0 || e.waiting(t) != 1 {
		t.Errorf("without a relay: sent %d, waiting %d", len(e.sent), e.waiting(t))
	}
}

func TestDeliverHoldsAnOwnerOverTheirLimits(t *testing.T) {
	e := newDeliverEnv(t)
	e.cfg.Owners = []Owner{{ID: 3, PerHour: 1, PerDay: 2}}
	first, second := e.queue(t, "a@example.org"), e.queue(t, "b@example.org")
	e.deliver(t)
	if len(e.sent) != 1 {
		t.Fatalf("sent %d in the first hour, want 1", len(e.sent))
	}
	if status, reason, attempts, hasData := e.row(t, second); status != "queued" || attempts != 0 || !hasData || !strings.Contains(reason, "hour") {
		t.Errorf("over the hourly limit: %s %q, %d attempts, body %v", status, reason, attempts, hasData)
	}
	e.now = e.now.Add(61 * time.Minute)
	e.deliver(t)
	if len(e.sent) != 2 {
		t.Fatalf("an hour later sent %d, want 2", len(e.sent))
	}
	third := e.queue(t, "c@example.org")
	e.now = e.now.Add(61 * time.Minute)
	e.deliver(t)
	if status, reason, _, _ := e.row(t, third); len(e.sent) != 2 || status != "queued" || !strings.Contains(reason, "day") {
		t.Errorf("over the daily limit: sent %d, %s %q", len(e.sent), status, reason)
	}
	_ = first
}

func TestDeliverDropsMailOfASiteSwitchedOff(t *testing.T) {
	e := newDeliverEnv(t)
	off := e.queue(t, "x@example.org")
	site := testSite
	site.Enabled = false
	e.cfg.Sites = []Site{site}
	e.deliver(t)
	if status, reason, _, hasData := e.row(t, off); len(e.sent) != 0 || status != "failed" || !strings.Contains(reason, "off") || hasData {
		t.Errorf("site switched off: sent %d, %s %q, body %v", len(e.sent), status, reason, hasData)
	}
	gone := e.queue(t, "y@example.org")
	e.cfg.Sites = nil
	e.deliver(t)
	if status, _, _, _ := e.row(t, gone); status != "failed" {
		t.Errorf("site removed: %s", status)
	}
}

func TestDeliverRetriesAndGivesUp(t *testing.T) {
	e := newDeliverEnv(t)
	id := e.queue(t, "x@example.org")
	e.reject = errors.New("connecting to the relay: connection refused")
	e.deliver(t)
	if status, reason, attempts, _ := e.row(t, id); status != "queued" || attempts != 1 || !strings.Contains(reason, "refused") {
		t.Fatalf("after a temporary failure: %s %q, %d attempts", status, reason, attempts)
	}
	e.deliver(t)
	if _, _, attempts, _ := e.row(t, id); attempts != 1 {
		t.Errorf("retried before its next try: %d attempts", attempts)
	}
	e.now = e.now.Add(time.Minute)
	e.reject = &textproto.Error{Code: 451, Msg: "4.3.0 try later"}
	e.deliver(t)
	if _, _, attempts, _ := e.row(t, id); attempts != 2 {
		t.Errorf("a 451 reply: %d attempts, want a second try", attempts)
	}
	e.now = e.now.Add(25 * time.Hour)
	e.deliver(t)
	if status, reason, _, hasData := e.row(t, id); status != "failed" || !strings.Contains(reason, "24 hours") || hasData {
		t.Errorf("after a day: %s %q, body %v", status, reason, hasData)
	}

	permanent := e.queue(t, "y@example.org")
	e.reject = errors.Join(errors.New("relay refused recipient y@example.org"), &textproto.Error{Code: 550, Msg: "5.1.1 no such user"})
	e.deliver(t)
	if status, reason, _, _ := e.row(t, permanent); status != "failed" || !strings.Contains(reason, "550") {
		t.Errorf("a 550 reply: %s %q", status, reason)
	}
}

func TestARelayFailureKeepsMailAndStopsThePass(t *testing.T) {
	e := newDeliverEnv(t)
	first, second := e.queue(t, "x@example.org"), e.queue(t, "y@example.org")
	e.reject = errors.Join(mailer.ErrRelay, &textproto.Error{Code: 535, Msg: "5.7.8 credentials invalid"})
	e.deliver(t)
	if status, reason, attempts, _ := e.row(t, first); status != "queued" || attempts != 1 || !strings.Contains(reason, "535") {
		t.Errorf("a refused login failed the message: %s %q, %d attempts", status, reason, attempts)
	}
	if _, _, attempts, _ := e.row(t, second); attempts != 0 {
		t.Errorf("the pass went on to another message after the relay failed: %d attempts", attempts)
	}
	rs := e.g.RelayState()
	if !strings.Contains(rs.Error, "535") || !rs.ErrorAt.Equal(e.now) || !rs.OKAt.IsZero() {
		t.Errorf("relay state after a refused login = %+v", rs)
	}

	e.reject = nil
	e.now = e.now.Add(time.Minute)
	e.deliver(t)
	if len(e.sent) != 2 {
		t.Fatalf("sent %d once the relay worked, want 2", len(e.sent))
	}
	if rs := e.g.RelayState(); !rs.OKAt.Equal(e.now) || rs.Error == "" {
		t.Errorf("relay state after it worked again = %+v", rs)
	}
}
