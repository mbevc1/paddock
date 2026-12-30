package state

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestSiteMailIsOffUntilSwitchedOn(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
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
	blocked := func(want ...int) {
		t.Helper()
		if got, err := s.DirectMailBlockedVhosts(ctx); err != nil || !slices.Equal(got, want) {
			t.Errorf("sites with direct mail blocked = %v, %v; want %v", got, err, want)
		}
	}
	blocked()
	if err := s.SetVhostDirectMailBlocked(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || !got.DirectMailBlocked || !got.MailEnabled {
		t.Errorf("after blocking direct mail: %+v, %v; mail() stays on", got, err)
	}
	blocked(v.N)
	if err := s.SetVhostDirectMailBlocked(ctx, v.N, false); err != nil {
		t.Fatal(err)
	}
	blocked()
	r, err := s.CreateRedirectVhost(ctx, o.ID, Redirect{URL: "https://a.example.com/", Code: 301}, "b.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostMail(ctx, r.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("mail on a redirect: %v, want not found", err)
	}
	if err := s.SetVhostDirectMailBlocked(ctx, r.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("blocking a redirect's direct mail: %v, want not found", err)
	}
}

func TestOwnerMailLimits(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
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
