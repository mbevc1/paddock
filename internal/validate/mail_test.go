package validate

import (
	"errors"
	"strings"
	"testing"
)

func TestMailRelay(t *testing.T) {
	host, from, err := MailRelay("SMTP.Example.NET", 587, MailTLSStartTLS, "apikey", "p@ss word", "Paddock@Panel.Example.COM")
	if err != nil || host != "smtp.example.net" || from != "Paddock@panel.example.com" {
		t.Errorf("MailRelay = %q, %q, %v", host, from, err)
	}
	if _, _, err := MailRelay("smtp.example.net", 465, MailTLSImplicit, "", "", "paddock@example.com"); err != nil {
		t.Errorf("relay without a login refused: %v", err)
	}
	ok := func() (string, int, string, string, string, string) {
		return "smtp.example.net", 587, MailTLSStartTLS, "user", "pass", "paddock@example.com"
	}
	for name, change := range map[string]func(h *string, p *int, m, u, pw, f *string){
		"empty host":            func(h *string, _ *int, _, _, _, _ *string) { *h = "" },
		"IP host":               func(h *string, _ *int, _, _, _, _ *string) { *h = "192.0.2.10" },
		"single-label host":     func(h *string, _ *int, _, _, _, _ *string) { *h = "localhost" },
		"port 0":                func(_ *string, p *int, _, _, _, _ *string) { *p = 0 },
		"port 65536":            func(_ *string, p *int, _, _, _, _ *string) { *p = 65536 },
		"plain text":            func(_ *string, _ *int, m, _, _, _ *string) { *m = "none" },
		"username with space":   func(_ *string, _ *int, _, u, _, _ *string) { *u = "a user" },
		"username newline":      func(_ *string, _ *int, _, u, _, _ *string) { *u = "user\r\nRSET" },
		"long username":         func(_ *string, _ *int, _, u, _, _ *string) { *u = strings.Repeat("u", 256) },
		"password newline":      func(_ *string, _ *int, _, _, pw, _ *string) { *pw = "pass\nword" },
		"password NUL":          func(_ *string, _ *int, _, _, pw, _ *string) { *pw = "pass\x00" },
		"long password":         func(_ *string, _ *int, _, _, pw, _ *string) { *pw = strings.Repeat("p", 257) },
		"password, no user":     func(_ *string, _ *int, _, u, _, _ *string) { *u = "" },
		"empty sender":          func(_ *string, _ *int, _, _, _, f *string) { *f = "" },
		"sender with newline":   func(_ *string, _ *int, _, _, _, f *string) { *f = "a@example.com\r\nRCPT TO:<x@y.z>" },
		"sender without domain": func(_ *string, _ *int, _, _, _, f *string) { *f = "paddock" },
	} {
		h, p, m, u, pw, f := ok()
		change(&h, &p, &m, &u, &pw, &f)
		if _, _, err := MailRelay(h, p, m, u, pw, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
		}
	}
}
