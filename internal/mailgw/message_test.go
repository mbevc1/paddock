package mailgw

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	testSite   = Site{UID: 1000000001, ID: "v00001", OwnerID: 3, Enabled: true, Domains: []string{"www.shop.example", "shop.example", "shop2.example"}}
	testLimits = Limits{MaxBytes: 1 << 20, MaxRecipients: 5}
	testNow    = time.Date(2026, 12, 17, 18, 30, 0, 0, time.UTC)
)

func msg(lines ...string) []byte { return []byte(strings.Join(lines, "\n")) }

func TestPrepareRewritesAMessageForTheRelay(t *testing.T) {
	data := msg(
		"From: Shop <orders@shop.example>",
		"To: a@example.org, B <b@example.org>",
		"Cc: c@example.org",
		"Bcc: hidden@example.org, a@example.org",
		"Subject: Your order",
		"X-PHP-Originating-Script: 1000000001:checkout.php",
		"",
		"Thanks.",
		"Line two.")
	m, err := Prepare(testSite, nil, data, testLimits, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if m.From != "orders@shop.example" || m.Script != "checkout.php" {
		t.Errorf("from %q, script %q", m.From, m.Script)
	}
	if want := []string{"a@example.org", "b@example.org", "c@example.org", "hidden@example.org"}; !slices.Equal(m.Recipients, want) {
		t.Errorf("recipients = %q, want %q", m.Recipients, want)
	}
	out := string(m.Data)
	for _, gone := range []string{"Bcc:", "hidden@", "X-PHP-Originating-Script"} {
		if strings.Contains(out, gone) {
			t.Errorf("relayed message still has %q:\n%s", gone, out)
		}
	}
	for _, want := range []string{"From: Shop <orders@shop.example>\r\n", "Cc: c@example.org\r\n", "Date: Thu, 17 Dec 2026 18:30:00 +0000\r\n",
		"Message-ID: <", "@shop.example>\r\n", "\r\n\r\nThanks.\r\nLine two."} {
		if !strings.Contains(out, want) {
			t.Errorf("relayed message lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") {
		t.Error("relayed message has a bare LF")
	}
	if m.MessageID == "" || !strings.Contains(out, "Message-ID: "+m.MessageID+"\r\n") {
		t.Errorf("message ID %q not in the message", m.MessageID)
	}
}

func TestPrepareKeepsADateAndMessageIDItHas(t *testing.T) {
	m, err := Prepare(testSite, nil, msg("From: a@shop.example", "To: x@example.org", "Date: Mon, 1 Dec 2026 10:00:00 +0000",
		"Message-ID: <abc@shop.example>", "", "hi"), testLimits, testNow)
	if err != nil {
		t.Fatal(err)
	}
	out := string(m.Data)
	if m.MessageID != "<abc@shop.example>" || strings.Count(out, "Message-ID:") != 1 || strings.Count(out, "Date:") != 1 {
		t.Errorf("message ID %q in:\n%s", m.MessageID, out)
	}
}

func TestPrepareSenders(t *testing.T) {
	to := "To: x@example.org"
	for _, c := range []struct {
		name     string
		args     []string
		data     []byte
		envelope string
	}{
		{"From header", nil, msg("From: a@shop2.example", to, "", "b"), "a@shop2.example"},
		{"-f", []string{"-f", "bounce@shop.example"}, msg("From: a@shop.example", to, "", "b"), "bounce@shop.example"},
		{"-fADDR", []string{"-fbounce@shop.example"}, msg("From: a@shop.example", to, "", "b"), "bounce@shop.example"},
		{"-r", []string{"-r", "bounce@shop.example"}, msg("From: a@shop.example", to, "", "b"), "bounce@shop.example"},
		{"flags PHP passes", []string{"-t", "-i", "-oi"}, msg("From: a@shop.example", to, "", "b"), "a@shop.example"},
		{"site domain without www", nil, msg("From: a@shop.example", to, "", "b"), "a@shop.example"},
		{"no From", nil, msg(to, "", "b"), "noreply@shop.example"},
		{"no From, -f", []string{"-fbounce@shop.example"}, msg(to, "", "b"), "bounce@shop.example"},
	} {
		m, err := Prepare(testSite, c.args, c.data, testLimits, testNow)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if m.From != c.envelope || !strings.Contains(string(m.Data), "From: ") {
			t.Errorf("%s: envelope %q, want %q:\n%s", c.name, m.From, c.envelope, m.Data)
		}
	}
}

func TestPrepareRefuses(t *testing.T) {
	to := "To: x@example.org"
	long := make([]string, 6)
	for i := range long {
		long[i] = "r" + string(rune('a'+i)) + "@example.org"
	}
	for name, c := range map[string]struct {
		args []string
		data []byte
	}{
		"recipients on the command line": {[]string{"x@example.org"}, msg("From: a@shop.example", to, "", "b")},
		"an unknown option":              {[]string{"-bs"}, msg("From: a@shop.example", to, "", "b")},
		"-f without an address":          {[]string{"-f"}, msg("From: a@shop.example", to, "", "b")},
		"From at another domain":         {nil, msg("From: a@bank.example", to, "", "b")},
		"From at a subdomain":            {nil, msg("From: a@mail.shop.example", to, "", "b")},
		"From at a parent of a non-www":  {nil, msg("From: a@example", to, "", "b")},
		"envelope at another domain":     {[]string{"-fa@bank.example"}, msg("From: a@shop.example", to, "", "b")},
		"two From addresses":             {nil, msg("From: a@shop.example, b@shop.example", to, "", "b")},
		"no recipients":                  {nil, msg("From: a@shop.example", "", "b")},
		"too many recipients":            {nil, msg("From: a@shop.example", "To: "+strings.Join(long, ", "), "", "b")},
		"a NUL in a header":              {nil, msg("From: a@shop.example", "To: x@example.org\x00", "", "b")},
		"a bare CR":                      {nil, msg("From: a@shop.example", to, "", "b\rRCPT TO:<y@example.org>")},
		"a malformed header":             {nil, msg("From: a@shop.example", to, "not a header", "", "b")},
		"an unparsable recipient":        {nil, msg("From: a@shop.example", "To: <x@example.org", "", "b")},
		"too large":                      {nil, msg("From: a@shop.example", to, "", strings.Repeat("x", 1<<20))},
	} {
		if _, err := Prepare(testSite, c.args, c.data, testLimits, testNow); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
}

func TestPrepareAllowsTheParentOfAWWWDomain(t *testing.T) {
	site := Site{UID: 1, ID: "v00009", OwnerID: 1, Enabled: true, Domains: []string{"www.only.example"}}
	if _, err := Prepare(site, nil, msg("From: a@only.example", "To: x@example.org", "", "b"), testLimits, testNow); err != nil {
		t.Errorf("parent of the www domain refused: %v", err)
	}
	if _, err := Prepare(site, nil, msg("From: a@example", "To: x@example.org", "", "b"), testLimits, testNow); !errors.Is(err, ErrRefused) {
		t.Errorf("grandparent accepted: %v", err)
	}
}
