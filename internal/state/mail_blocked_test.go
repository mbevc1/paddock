package state

import (
	"context"
	"testing"
	"time"
)

func TestMailBlocked(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if c, err := s.MailBlockedCursor(ctx); err != nil || c != "" {
		t.Errorf("a fresh cursor = %q, %v", c, err)
	}
	base := time.Date(2026, 12, 19, 13, 47, 0, 0, time.UTC)
	site, other := 1_000_000_006, 1_000_000_007
	rows := []MailBlocked{
		{UID: site, At: base.Add(-40 * 24 * time.Hour), Address: "192.0.2.1", Port: 25},
		{UID: site, At: base, Address: "142.251.127.27", Port: 25},
		{UID: site, At: base.Add(time.Second), Address: "142.251.127.27", Port: 25},
		{UID: other, At: base, Address: "198.51.100.9", Port: 25},
	}
	if err := s.AddMailBlocked(ctx, rows, "s=1;i=2", base.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.MailBlockedCursor(ctx); c != "s=1;i=2" {
		t.Errorf("cursor = %q", c)
	}
	got, total, err := s.MailBlockedFor(ctx, site, 1)
	if err != nil || total != 2 || len(got) != 1 || !got[0].At.Equal(base.Add(time.Second)) || got[0].Address != "142.251.127.27" || got[0].Port != 25 {
		t.Errorf("site's newest = %+v, total %d, %v; the one older than 30 days is pruned", got, total, err)
	}
	if err := s.AddMailBlocked(ctx, rows[1:2], "s=1;i=3", base.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.MailBlockedCursor(ctx); c != "s=1;i=3" {
		t.Errorf("cursor after a read with nothing new = %q", c)
	}
	if _, total, _ := s.MailBlockedFor(ctx, other, 10); total != 1 {
		t.Errorf("the other site's total = %d", total)
	}
}

func TestSitesMailPorts(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if on, err := s.SitesMailPorts(ctx); err != nil || !on {
		t.Errorf("default = %v, %v; want on", on, err)
	}
	for _, want := range []bool{false, true, false} {
		if err := s.SetSitesMailPorts(ctx, want); err != nil {
			t.Fatal(err)
		}
		if on, err := s.SitesMailPorts(ctx); err != nil || on != want {
			t.Errorf("after setting %v: %v, %v", want, on, err)
		}
	}
}
