// Package mailer sends mail through an SMTP relay, over TLS only.
package mailer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// timeout bounds a whole delivery when the context has no earlier deadline.
const timeout = time.Minute

// Relay is how to reach an SMTP relay. TLS is "starttls" or "tls" (TLS from the first byte);
// an empty Username sends without logging in.
type Relay struct {
	Host     string
	Port     int
	TLS      string
	Username string
	Password string
	// HeloName is the name given in EHLO; empty gives "localhost".
	HeloName string

	dialAddr string
	rootCAs  *x509.CertPool
}

// ErrRelay marks a failure to reach, secure or log in to the relay. It says nothing about the
// message, which can be sent once the relay works again.
var ErrRelay = errors.New("relay unavailable")

// relayError keeps its message's text and lets errors.Is find ErrRelay and errors.As the
// relay's reply.
type relayError struct{ err error }

func (e relayError) Error() string   { return e.err.Error() }
func (e relayError) Unwrap() []error { return []error{ErrRelay, e.err} }

func relayFailed(format string, a ...any) error { return relayError{fmt.Errorf(format, a...)} }

// Send delivers msg from one sender to the recipients through the relay. It refuses a relay
// that offers no STARTTLS or whose certificate does not match its host, so neither the login
// nor the message crosses in clear.
func Send(ctx context.Context, r Relay, from string, to []string, msg []byte) error {
	addr := r.dialAddr
	if addr == "" {
		addr = net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > timeout {
		deadline = time.Now().Add(timeout)
	}
	d := net.Dialer{Deadline: deadline}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return relayFailed("connecting to the relay: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return relayError{err}
	}
	tlsConf := &tls.Config{ServerName: r.Host, MinVersion: tls.VersionTLS12, RootCAs: r.rootCAs}
	if r.TLS == "tls" {
		tc := tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return relayFailed("TLS with the relay: %w", err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, r.Host)
	if err != nil {
		return relayFailed("relay greeting: %w", err)
	}
	defer c.Close()
	if r.HeloName != "" {
		if err := c.Hello(r.HeloName); err != nil {
			return relayFailed("relay refused EHLO: %w", err)
		}
	}
	if r.TLS != "tls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return relayFailed("relay offers no STARTTLS")
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return relayFailed("STARTTLS with the relay: %w", err)
		}
	}
	if r.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, r.Host)); err != nil {
			return relayFailed("relay refused the login: %w", err)
		}
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("relay refused the sender: %w", err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("relay refused recipient %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("relay refused the message: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("sending the message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("relay refused the message: %w", err)
	}
	// The relay has the message once it accepts DATA; a failed QUIT must not send it again.
	_ = c.Quit()
	return nil
}

// TestMessage returns a short plain-text message that tells its reader the relay works.
// host names the server that sent it.
func TestMessage(from, to, host string, now time.Time) []byte {
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	_, domain, _ := strings.Cut(from, "@")
	lines := []string{
		"From: " + from,
		"To: " + to,
		"Subject: Paddock test message",
		"Date: " + now.Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Paddock on " + host + " sent this message through its SMTP relay.",
		"The relay settings work.",
		"",
	}
	return []byte(strings.Join(lines, "\r\n"))
}
