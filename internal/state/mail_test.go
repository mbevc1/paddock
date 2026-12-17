package state

import (
	"context"
	"errors"
	"testing"
)

func TestSiteMailIsOffUntilSwitchedOn(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, _ := s.CreateOwner(ctx, "acme", multiSiteLimits())
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || got.MailEnabled {
		t.Errorf("a new site: MailEnabled = %v, %v", got.MailEnabled, err)
	}
	if err := s.SetVhostMail(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || !got.MailEnabled {
		t.Errorf("after switching on: MailEnabled = %v, %v", got.MailEnabled, err)
	}
	r, err := s.CreateRedirectVhost(ctx, o.ID, Redirect{URL: "https://a.example.com/", Code: 301}, "b.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostMail(ctx, r.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("mail on a redirect: %v, want not found", err)
	}
}

func TestOwnerMailLimits(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if l := DefaultLimits(); l.MaxMailPerHour != 100 || l.MaxMailPerDay != 500 {
		t.Errorf("default mail limits = %d an hour, %d a day; want 100 and 500", l.MaxMailPerHour, l.MaxMailPerDay)
	}
	l := DefaultLimits()
	l.MaxMailPerHour, l.MaxMailPerDay = 20, 80
	o, err := s.CreateOwner(ctx, "acme", l)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetLimits(ctx, o.ID); err != nil || got.MaxMailPerHour != 20 || got.MaxMailPerDay != 80 {
		t.Errorf("stored mail limits = %d, %d, %v", got.MaxMailPerHour, got.MaxMailPerDay, err)
	}
	l.MaxMailPerHour = -1
	if err := s.SetLimits(ctx, o.ID, l); !errors.Is(err, ErrConflict) {
		t.Errorf("a negative mail limit: %v, want a conflict", err)
	}
}
