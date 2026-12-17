package state

import (
	"context"
	"testing"
)

func TestMailRelayStartsUnsetAndChanges(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	got, err := s.MailRelay(ctx)
	if err != nil || got != (MailRelay{Port: 587, TLS: "starttls"}) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	want := MailRelay{Host: "smtp.example.net", Port: 465, TLS: "tls", Username: "paddock", Password: "s3cret pass", From: "paddock@panel.example.com"}
	if err := s.SetMailRelay(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MailRelay(ctx); err != nil || got != want {
		t.Errorf("after set = %+v, %v; want %+v", got, err, want)
	}
}

func TestMailRelayRefusesPlainText(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.SetMailRelay(ctx, MailRelay{Host: "smtp.example.net", Port: 25, TLS: "none"}); err == nil {
		t.Error("stored a relay without TLS")
	}
}
