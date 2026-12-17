package state

import (
	"context"
	"testing"
)

func TestReconciledVersion(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if v, err := s.ReconciledVersion(ctx); err != nil || v != "" {
		t.Fatalf("fresh ReconciledVersion = %q, %v", v, err)
	}
	for _, want := range []string{"0.5.1", "0.5.2"} {
		if err := s.SetReconciledVersion(ctx, want); err != nil {
			t.Fatal(err)
		}
		if v, err := s.ReconciledVersion(ctx); err != nil || v != want {
			t.Errorf("ReconciledVersion = %q, %v; want %q", v, err, want)
		}
	}
}

func TestMailAlerts(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if a, err := s.MailAlerts(ctx); err != nil || a.Relay || a.Gateway || len(a.Owners) != 0 || len(a.Sites) != 0 {
		t.Fatalf("fresh MailAlerts = %+v, %v", a, err)
	}
	want := MailAlerts{Relay: true, Owners: []int64{3, 7}, Sites: []string{"v00012"}}
	if err := s.SetMailAlerts(ctx, want); err != nil {
		t.Fatal(err)
	}
	if a, err := s.MailAlerts(ctx); err != nil || !a.Equal(want) {
		t.Errorf("MailAlerts = %+v, %v; want %+v", a, err, want)
	}
	if want.Equal(MailAlerts{Relay: true, Owners: []int64{3}, Sites: []string{"v00012"}}) {
		t.Error("alerts with fewer owners compare equal")
	}
}
