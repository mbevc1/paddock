package ops

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailer"
)

const relayPass = "s3cret relay pass"

func relayArgs() MailRelayArgs {
	return MailRelayArgs{Host: "SMTP.Example.NET", Port: 587, TLS: "starttls", Username: "apikey", Password: relayPass, From: "paddock@panel.example.com"}
}

func TestMailRelaySettings(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := vhostEnv(t)
	admin := adminSession(t, e, web)
	var got MailRelayView
	wantCode(t, web.Call(ctx, "mail.relay.get", owner, "", struct{}{}, &got), api.CodeForbidden)
	if err := web.Call(ctx, "mail.relay.get", admin, "", struct{}{}, &got); err != nil || got != (MailRelayView{Port: 587, TLS: "starttls"}) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	wantCode(t, web.Call(ctx, "mail.relay.set", owner, "", relayArgs(), nil), api.CodeForbidden)
	bad := relayArgs()
	bad.TLS = "none"
	wantCode(t, web.Call(ctx, "mail.relay.set", admin, "", bad, nil), api.CodeInvalidArgument)
	noPass := relayArgs()
	noPass.Password = ""
	wantCode(t, web.Call(ctx, "mail.relay.set", admin, "", noPass, nil), api.CodeInvalidArgument)

	if err := web.Call(ctx, "mail.relay.set", admin, "", relayArgs(), nil); err != nil {
		t.Fatal(err)
	}
	want := MailRelayView{Host: "smtp.example.net", Port: 587, TLS: "starttls", Username: "apikey", PasswordSet: true, From: "paddock@panel.example.com"}
	if err := web.Call(ctx, "mail.relay.get", admin, "", struct{}{}, &got); err != nil || got != want {
		t.Errorf("after set = %+v, %v; want %+v", got, err, want)
	}

	keep := relayArgs()
	keep.Password, keep.Port, keep.TLS = "", 465, "tls"
	if err := web.Call(ctx, "mail.relay.set", admin, "", keep, nil); err != nil {
		t.Fatal(err)
	}
	if m, err := e.store.MailRelay(ctx); err != nil || m.Password != relayPass || m.Port != 465 || m.TLS != "tls" {
		t.Errorf("saving without a password = %+v, %v; want the stored password kept", m, err)
	}
	other := keep
	other.Username = "someone-else"
	wantCode(t, web.Call(ctx, "mail.relay.set", admin, "", other, nil), api.CodeInvalidArgument)
	anon := keep
	anon.Username = ""
	if err := web.Call(ctx, "mail.relay.set", admin, "", anon, nil); err != nil {
		t.Fatal(err)
	}
	if m, err := e.store.MailRelay(ctx); err != nil || m.Password != "" || m.Username != "" {
		t.Errorf("without a username = %+v, %v; want the password dropped", m, err)
	}

	if err := web.Call(ctx, "mail.relay.set", admin, "", MailRelayArgs{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "mail.relay.get", admin, "", struct{}{}, &got); err != nil || got != (MailRelayView{Port: 587, TLS: "starttls"}) {
		t.Errorf("after turning it off = %+v, %v", got, err)
	}

	entries, err := e.store.ListAudit(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	sets := 0
	for _, en := range entries {
		if strings.Contains(en.Args, relayPass) {
			t.Errorf("audit entry %s holds the relay password", en.Op)
		}
		if en.Op == "mail.relay.set" {
			sets++
		}
	}
	if sets == 0 {
		t.Error("relay changes left no audit entry")
	}
}

func TestMailRelayTestMessage(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := vhostEnv(t)
	admin := adminSession(t, e, web)
	var sent struct {
		relay mailer.Relay
		from  string
		to    []string
		msg   string
	}
	var sendErr error
	e.host.SendMail = func(_ context.Context, r mailer.Relay, from string, to []string, msg []byte) error {
		sent.relay, sent.from, sent.to, sent.msg = r, from, to, string(msg)
		return sendErr
	}
	test := MailRelayTestArgs{To: "admin@example.org"}
	wantCode(t, web.Call(ctx, "mail.relay.test", admin, "", test, nil), api.CodeConflict)
	if err := web.Call(ctx, "mail.relay.set", admin, "", relayArgs(), nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "mail.relay.test", owner, "", test, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "mail.relay.test", admin, "", MailRelayTestArgs{To: "admin@example.org\r\nBcc: x@example.org"}, nil), api.CodeInvalidArgument)

	if err := web.Call(ctx, "mail.relay.test", admin, "", test, nil); err != nil {
		t.Fatal(err)
	}
	if sent.relay.Host != "smtp.example.net" || sent.relay.Username != "apikey" || sent.relay.Password != relayPass || sent.relay.TLS != "starttls" {
		t.Errorf("sent through %+v", sent.relay)
	}
	if sent.from != "paddock@panel.example.com" || len(sent.to) != 1 || sent.to[0] != "admin@example.org" || !strings.Contains(sent.msg, "To: admin@example.org\r\n") {
		t.Errorf("sent from %q to %q: %q", sent.from, sent.to, sent.msg)
	}

	sendErr = errors.New("relay refused the login: 535 5.7.8 credentials invalid")
	err := web.Call(ctx, "mail.relay.test", admin, "", test, nil)
	if ae := api.AsError(err); ae == nil || ae.Code != api.CodeApplyFailed || !strings.Contains(ae.Message, "535") || strings.Contains(ae.Message, relayPass) {
		t.Errorf("relay failure = %v; want apply_failed with the relay's reply", err)
	}
}
