package state

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPMA(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	p, err := s.GetPMA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Enabled || p.Hostname != "" || p.Current != "" || !p.CheckedAt.IsZero() {
		t.Fatalf("fresh site = %+v", p)
	}
	if err := s.SetPMASite(ctx, true, "db.panel.example.com", "panel.example.com", "8.3"); !errors.Is(err, ErrConflict) {
		t.Fatalf("PHP not installed: err = %v", err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPMASite(ctx, true, "db.panel.example.com", "panel.example.com", "8.3"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPMARelease(ctx, "5.2.3", ">=7.2,<8.6", "5.2.2", ">=7.2,<8.5"); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	if err := s.SetPMACheck(ctx, "5.2.3", ">=7.2,<8.6", "6.0.1", at); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPMANotified(ctx, "5.2.3"); err != nil {
		t.Fatal(err)
	}
	p, err = s.GetPMA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := PMA{Enabled: true, Hostname: "db.panel.example.com", PanelHost: "panel.example.com", PHPVersion: "8.3", Current: "5.2.3", CurrentPHP: ">=7.2,<8.6", Previous: "5.2.2", PreviousPHP: ">=7.2,<8.5",
		Latest: "5.2.3", LatestPHP: ">=7.2,<8.6", NewerMajor: "6.0.1", CheckedAt: at, Notified: "5.2.3"}
	if p != want {
		t.Errorf("site = %+v\nwant %+v", p, want)
	}
	if err := s.RemovePHPVersion(ctx, "8.3"); !errors.Is(err, ErrConflict) {
		t.Errorf("removing the site's PHP version: err = %v", err)
	}
}

func TestPMAHostnameAndVhostDomainsExclude(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "shop.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPMASite(ctx, false, "shop.example.com", "", ""); !errors.Is(err, ErrConflict) {
		t.Errorf("hostname of a vhost: err = %v", err)
	}
	if err := s.SetPMASite(ctx, false, "db.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "db.example.com", nil); !errors.Is(err, ErrConflict) {
		t.Errorf("vhost on the phpMyAdmin hostname: err = %v", err)
	}
	if err := s.SetAliases(ctx, v.N, []string{"db.example.com"}); !errors.Is(err, ErrConflict) {
		t.Errorf("alias on the phpMyAdmin hostname: err = %v", err)
	}
}

func TestPMAUsers(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, u := range []PMAUser{
		{Name: "pma_a", VhostN: 1, ExpiresAt: now.Add(time.Hour)},
		{Name: "pma_b", VhostN: 1, ExpiresAt: now.Add(-time.Minute)},
		{Name: "pma_c", VhostN: 2, ExpiresAt: now.Add(2 * time.Hour)},
	} {
		if err := s.AddPMAUser(ctx, u, now, 2); err != nil {
			t.Fatal(err)
		}
	}
	var limit *LimitError
	if err := s.AddPMAUser(ctx, PMAUser{Name: "pma_d", VhostN: 1, ExpiresAt: now.Add(time.Hour)}, now, 1); !errors.As(err, &limit) || limit.Resource != ResourcePMAUsers {
		t.Errorf("over the cap: err = %v", err)
	}
	names := func(us []PMAUser, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, u := range us {
			out = append(out, u.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(s.ListPMAUsers(ctx, 1, time.Time{})); got != "pma_a pma_b" {
		t.Errorf("vhost 1 = %s", got)
	}
	if got := names(s.ListPMAUsers(ctx, 0, now)); got != "pma_b" {
		t.Errorf("expired = %s", got)
	}
	if err := s.DeletePMAUser(ctx, "pma_b"); err != nil {
		t.Fatal(err)
	}
	if got := names(s.ListPMAUsers(ctx, 0, time.Time{})); got != "pma_a pma_c" {
		t.Errorf("all = %s", got)
	}
}
