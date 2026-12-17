package mailgw

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serve runs a gateway server on a temporary socket; callers are taken to be uid.
func serve(t *testing.T, e *deliverEnv, uid *atomic.Uint32, maxPerUID int) (string, chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	socket := filepath.Join(t.TempDir(), "gateway.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	kick := make(chan struct{}, 1)
	s := &Server{Gateway: e.g, MaxPerUID: maxPerUID, Kick: kick, PeerUID: func(*net.UnixConn) (uint32, error) { return uid.Load(), nil }}
	go func() { _ = s.Serve(ctx, ln) }()
	return socket, kick
}

func TestSubmitQueuesAMessage(t *testing.T) {
	e := newDeliverEnv(t)
	var uid atomic.Uint32
	uid.Store(testSite.UID)
	socket, kick := serve(t, e, &uid, 4)
	id, err := Submit(context.Background(), socket, []string{"-t", "-i"}, strings.NewReader("From: a@shop.example\nTo: x@example.org\n\nhello\n"))
	if err != nil || id == 0 {
		t.Fatalf("Submit = %d, %v", id, err)
	}
	if e.waiting(t) != 1 {
		t.Errorf("waiting = %d, want 1", e.waiting(t))
	}
	select {
	case <-kick:
	case <-time.After(time.Second):
		t.Error("queuing a message did not wake the sender")
	}
}

func TestSubmitRefusals(t *testing.T) {
	e := newDeliverEnv(t)
	off := testSite
	off.UID, off.ID, off.Enabled = 1000000002, "v00002", false
	e.cfg.Sites = append(e.cfg.Sites, off)
	var uid atomic.Uint32
	socket, _ := serve(t, e, &uid, 4)
	good := "From: a@shop.example\nTo: x@example.org\n\nhello\n"
	for _, c := range []struct {
		name, data, want string
		uid              uint32
	}{
		{"a user that is no site", good, "may not send mail", 1000},
		{"a site with mail off", good, "mail is off", off.UID},
		{"a sender at another domain", "From: a@bank.example\nTo: x@example.org\n\nhi\n", "not at one of the site's domains", testSite.UID},
		{"a message over the size limit", "From: a@shop.example\nTo: x@example.org\n\n" + strings.Repeat("x", testLimits.MaxBytes), "larger than", testSite.UID},
	} {
		uid.Store(c.uid)
		if _, err := Submit(context.Background(), socket, nil, strings.NewReader(c.data)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	if e.waiting(t) != 0 {
		t.Errorf("a refused message was queued")
	}
}

func TestSubmitRefusesAFullQueue(t *testing.T) {
	e := newDeliverEnv(t)
	e.cfg.MaxQueued = 1
	var uid atomic.Uint32
	uid.Store(testSite.UID)
	socket, _ := serve(t, e, &uid, 4)
	msg := "From: a@shop.example\nTo: x@example.org\n\nhello\n"
	if _, err := Submit(context.Background(), socket, nil, strings.NewReader(msg)); err != nil {
		t.Fatal(err)
	}
	if _, err := Submit(context.Background(), socket, nil, strings.NewReader(msg)); err == nil || !strings.Contains(err.Error(), "waiting") {
		t.Errorf("second message = %v, want a full queue", err)
	}
}

func TestOneUserHoldsAtMostItsShareOfConnections(t *testing.T) {
	e := newDeliverEnv(t)
	var uid atomic.Uint32
	uid.Store(testSite.UID)
	socket, _ := serve(t, e, &uid, 1)
	var d net.Dialer
	held, err := d.DialContext(context.Background(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if line, err := bufio.NewReader(held).ReadString('\n'); err != nil || !strings.Contains(line, "ready") {
		t.Fatalf("first connection: %q, %v", line, err)
	}
	if _, err := Submit(context.Background(), socket, nil, strings.NewReader("From: a@shop.example\nTo: x@example.org\n\nhi\n")); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("second connection = %v, want too many", err)
	}
}
