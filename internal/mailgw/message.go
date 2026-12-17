// Package mailgw is the mail gateway: it takes messages that sites hand to sendmail, checks
// them against the site and its owner's limits, queues them, and sends them through the relay.
package mailgw

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// ErrRefused marks a message the gateway will not send; its text is for the site.
var ErrRefused = errors.New("refused")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Site is what the gateway knows of one site. Domains lists its primary domain first.
type Site struct {
	UID     uint32   `json:"uid"`
	ID      string   `json:"id"`
	OwnerID int64    `json:"owner_id"`
	Enabled bool     `json:"enabled"`
	Domains []string `json:"domains"`
}

// Limits bound one message.
type Limits struct {
	MaxBytes      int `json:"max_bytes"`
	MaxRecipients int `json:"max_recipients"`
}

// Message is a checked message ready to queue: From is the envelope sender, and Data has
// CRLF line endings, no Bcc and no X-PHP-Originating-Script header.
type Message struct {
	From       string
	Recipients []string
	Script     string
	MessageID  string
	Data       []byte
}

// header is one header field: its name and its lines as written, without line endings.
type header struct {
	name  string
	lines []string
}

// dropped headers never reach the relay: Bcc would show the hidden recipients, and PHP's
// originating script names a file on the server.
var dropped = map[string]bool{"bcc": true, "x-php-originating-script": true}

// Prepare checks a message a site handed to sendmail with args, and rewrites it for the relay.
// Recipients come from To, Cc and Bcc, as with sendmail -t.
func Prepare(site Site, args []string, data []byte, lim Limits, now time.Time) (Message, error) {
	if len(data) > lim.MaxBytes {
		return Message{}, refuse("message is larger than %d bytes", lim.MaxBytes)
	}
	envelope, err := parseArgs(args)
	if err != nil {
		return Message{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return Message{}, refuse("message has a NUL byte")
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(text, '\r') {
		return Message{}, refuse("message has a carriage return outside a line ending")
	}
	head, body, _ := strings.Cut(text, "\n\n")
	fields, err := parseHeader(head)
	if err != nil {
		return Message{}, err
	}
	// parsed holds each header's values by lowercase name.
	parsed := map[string][]string{}
	get := func(name string) string {
		if v := parsed[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	for _, f := range fields {
		k := strings.ToLower(f.name)
		parsed[k] = append(parsed[k], strings.TrimSpace(strings.TrimPrefix(strings.Join(f.lines, "\n"), f.name+":")))
	}

	var m Message
	from := ""
	if vals := parsed["from"]; len(vals) > 0 {
		list, err := mail.ParseAddressList(strings.Join(vals, ", "))
		if err != nil || len(list) != 1 {
			return Message{}, refuse("the From header must hold exactly one address")
		}
		from = list[0].Address
		if !allowed(site, from) {
			return Message{}, refuse("From address %s is not at one of the site's domains", from)
		}
	}
	if envelope == "" {
		envelope = from
	}
	if envelope == "" {
		envelope = "noreply@" + strings.TrimPrefix(site.Domains[0], "www.")
	}
	if !allowed(site, envelope) {
		return Message{}, refuse("sender %s is not at one of the site's domains", envelope)
	}
	if from == "" {
		fields = append([]header{{name: "From", lines: []string{"From: " + envelope}}}, fields...)
	}
	m.From = envelope

	seen := map[string]bool{}
	for _, name := range []string{"to", "cc", "bcc"} {
		for _, v := range parsed[name] {
			if strings.TrimSpace(v) == "" {
				continue
			}
			list, err := mail.ParseAddressList(v)
			if err != nil {
				return Message{}, refuse("cannot read the %s header: %v", name, err)
			}
			for _, a := range list {
				k := strings.ToLower(a.Address)
				if !seen[k] {
					seen[k] = true
					m.Recipients = append(m.Recipients, a.Address)
				}
			}
		}
	}
	if len(m.Recipients) == 0 {
		return Message{}, refuse("message has no recipients in To, Cc or Bcc")
	}
	if len(m.Recipients) > lim.MaxRecipients {
		return Message{}, refuse("message has %d recipients; at most %d are allowed", len(m.Recipients), lim.MaxRecipients)
	}

	if s := get("x-php-originating-script"); s != "" {
		_, m.Script, _ = strings.Cut(s, ":")
	}
	if get("date") == "" {
		fields = append(fields, header{name: "Date", lines: []string{"Date: " + now.Format(time.RFC1123Z)}})
	}
	m.MessageID = get("message-id")
	if m.MessageID == "" {
		_, domain, _ := strings.Cut(envelope, "@")
		m.MessageID = "<" + randomID() + "@" + domain + ">"
		fields = append(fields, header{name: "Message-ID", lines: []string{"Message-ID: " + m.MessageID}})
	}

	var out strings.Builder
	for _, f := range fields {
		if dropped[strings.ToLower(f.name)] {
			continue
		}
		for _, l := range f.lines {
			out.WriteString(l + "\r\n")
		}
	}
	out.WriteString("\r\n")
	out.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	m.Data = []byte(out.String())
	return m, nil
}

// parseArgs reads the sendmail options PHP and mail libraries pass, and returns the envelope
// sender that -f or -r named.
func parseArgs(args []string) (string, error) {
	envelope := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-t" || a == "-i" || a == "-oi":
		case a == "-f" || a == "-r":
			if i+1 >= len(args) || args[i+1] == "" {
				return "", refuse("%s needs an address", a)
			}
			i++
			envelope = args[i]
		case strings.HasPrefix(a, "-f") || strings.HasPrefix(a, "-r"):
			envelope = a[2:]
		case strings.HasPrefix(a, "-"):
			return "", refuse("sendmail option %s is not supported", a)
		default:
			return "", refuse("recipients on the command line are not supported; name them in To, Cc or Bcc")
		}
	}
	if envelope != "" {
		addr, err := mail.ParseAddress(envelope)
		if err != nil {
			return "", refuse("cannot read sender %q", envelope)
		}
		envelope = addr.Address
	}
	return envelope, nil
}

// parseHeader splits a header block into fields, keeping each field's lines as written.
func parseHeader(head string) ([]header, error) {
	var fields []header
	for _, l := range strings.Split(head, "\n") {
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			if len(fields) == 0 {
				return nil, refuse("message starts with a continuation line")
			}
			fields[len(fields)-1].lines = append(fields[len(fields)-1].lines, l)
			continue
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, refuse("malformed header line %q", truncate(l, 60))
		}
		fields = append(fields, header{name: name, lines: []string{l}})
	}
	return fields, nil
}

// allowed says whether an address is at one of the site's domains, or at a www domain's
// parent, such as shop.example for www.shop.example.
func allowed(site Site, addr string) bool {
	_, domain, ok := strings.Cut(addr, "@")
	if !ok {
		return false
	}
	domain = strings.ToLower(domain)
	for _, d := range site.Domains {
		if d == domain || d == "www."+domain {
			return true
		}
	}
	return false
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
