package mailer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

const relayName = "smtp.example.test"

// fakeRelay is an SMTP server that records what a client sends it.
type fakeRelay struct {
	implicitTLS   bool
	offerStartTLS bool
	user, pass    string
	cert          tls.Certificate
	// rejectRcpt refuses every recipient; failQuit answers QUIT with an error.
	rejectRcpt, failQuit bool

	mu       sync.Mutex
	commands []string
	auth     string
	from     string
	to       []string
	data     string
}

func (f *fakeRelay) record(cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, cmd)
}

func (f *fakeRelay) saw(verb string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, verb) {
			return true
		}
	}
	return false
}

func newCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: relayName}, DNSNames: []string{relayName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// start serves one connection and returns the address to dial.
func (f *fakeRelay) start(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		cfg := &tls.Config{Certificates: []tls.Certificate{f.cert}}
		secure := f.implicitTLS
		if secure {
			conn = tls.Server(conn, cfg)
		}
		tp := textproto.NewConn(conn)
		_ = tp.PrintfLine("220 %s ESMTP", relayName)
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			f.record(line)
			verb, arg, _ := strings.Cut(line, " ")
			switch strings.ToUpper(verb) {
			case "EHLO":
				ext := []string{relayName}
				if f.offerStartTLS && !secure {
					ext = append(ext, "STARTTLS")
				}
				if secure {
					ext = append(ext, "AUTH PLAIN")
				}
				for i, e := range ext {
					sep := "-"
					if i == len(ext)-1 {
						sep = " "
					}
					_ = tp.PrintfLine("250%s%s", sep, e)
				}
			case "STARTTLS":
				_ = tp.PrintfLine("220 ready")
				conn = tls.Server(conn, cfg)
				tp = textproto.NewConn(conn)
				secure = true
			case "AUTH":
				_, resp, _ := strings.Cut(arg, " ")
				raw, _ := base64.StdEncoding.DecodeString(resp)
				f.mu.Lock()
				f.auth = string(raw)
				f.mu.Unlock()
				if string(raw) == "\x00"+f.user+"\x00"+f.pass {
					_ = tp.PrintfLine("235 2.7.0 accepted")
				} else {
					_ = tp.PrintfLine("535 5.7.8 credentials invalid")
				}
			case "MAIL":
				f.mu.Lock()
				f.from = arg
				f.mu.Unlock()
				_ = tp.PrintfLine("250 ok")
			case "RCPT":
				if f.rejectRcpt {
					_ = tp.PrintfLine("550 5.1.1 no such user")
					continue
				}
				f.mu.Lock()
				f.to = append(f.to, arg)
				f.mu.Unlock()
				_ = tp.PrintfLine("250 ok")
			case "DATA":
				_ = tp.PrintfLine("354 go ahead")
				body, _ := tp.ReadDotLines()
				f.mu.Lock()
				f.data = strings.Join(body, "\n")
				f.mu.Unlock()
				_ = tp.PrintfLine("250 2.0.0 queued as 42")
			case "QUIT":
				if f.failQuit {
					_ = tp.PrintfLine("421 4.3.0 closing")
					return
				}
				_ = tp.PrintfLine("221 bye")
				return
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	}()
	return ln.Addr().String()
}

func relayTo(addr string, pool *x509.CertPool, mode, user, pass string) Relay {
	return Relay{Host: relayName, Port: 587, TLS: mode, Username: user, Password: pass, dialAddr: addr, rootCAs: pool}
}

func TestSendOverSTARTTLSWithLogin(t *testing.T) {
	cert, pool := newCert(t)
	f := &fakeRelay{offerStartTLS: true, user: "apikey", pass: "s3cret", cert: cert}
	addr := f.start(t)
	msg := []byte("Subject: hi\r\n\r\nbody line\r\n")
	if err := Send(context.Background(), relayTo(addr, pool, "starttls", "apikey", "s3cret"), "paddock@example.com", []string{"admin@example.org"}, msg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.auth != "\x00apikey\x00s3cret" || f.from != "FROM:<paddock@example.com>" || len(f.to) != 1 || f.to[0] != "TO:<admin@example.org>" {
		t.Errorf("relay saw auth %q, from %q, to %q", f.auth, f.from, f.to)
	}
	if f.data != "Subject: hi\n\nbody line" {
		t.Errorf("relay got data %q", f.data)
	}
}

func TestSendOverImplicitTLSWithoutLogin(t *testing.T) {
	cert, pool := newCert(t)
	f := &fakeRelay{implicitTLS: true, cert: cert}
	addr := f.start(t)
	if err := Send(context.Background(), relayTo(addr, pool, "tls", "", ""), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n")); err != nil {
		t.Fatal(err)
	}
	sawAuth := f.saw("AUTH")
	f.mu.Lock()
	defer f.mu.Unlock()
	if sawAuth || f.data != "x" {
		t.Errorf("relay saw commands %q and data %q", f.commands, f.data)
	}
}

func TestSendRefusesARelayWithoutSTARTTLS(t *testing.T) {
	cert, pool := newCert(t)
	f := &fakeRelay{cert: cert}
	addr := f.start(t)
	err := Send(context.Background(), relayTo(addr, pool, "starttls", "apikey", "s3cret"), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n"))
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v, want a STARTTLS refusal", err)
	}
	if f.saw("AUTH") || f.saw("MAIL") {
		t.Errorf("sent %q over plain text", f.commands)
	}
}

func TestSendRefusesAnUntrustedCertificate(t *testing.T) {
	cert, _ := newCert(t)
	_, otherPool := newCert(t)
	f := &fakeRelay{offerStartTLS: true, user: "apikey", pass: "s3cret", cert: cert}
	addr := f.start(t)
	err := Send(context.Background(), relayTo(addr, otherPool, "starttls", "apikey", "s3cret"), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n"))
	if err == nil {
		t.Fatal("sent through a relay whose certificate is not trusted")
	}
	if f.saw("AUTH") {
		t.Error("sent the login to an untrusted relay")
	}
}

func TestSendReportsARefusedLoginWithoutThePassword(t *testing.T) {
	cert, pool := newCert(t)
	f := &fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert}
	addr := f.start(t)
	err := Send(context.Background(), relayTo(addr, pool, "starttls", "apikey", "wrong-pass"), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n"))
	if err == nil || !strings.Contains(err.Error(), "535") || strings.Contains(err.Error(), "wrong-pass") {
		t.Fatalf("err = %v, want the relay's 535 reply without the password", err)
	}
	if f.saw("MAIL") {
		t.Error("sent a message after the login failed")
	}
}

func TestRelayFailuresAreMarkedAsTheRelays(t *testing.T) {
	cert, pool := newCert(t)
	_, otherPool := newCert(t)
	send := func(f *fakeRelay, pool *x509.CertPool, pass string) error {
		return Send(context.Background(), relayTo(f.start(t), pool, "starttls", "apikey", pass), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n"))
	}
	for name, err := range map[string]error{
		"refused login":     send(&fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert}, pool, "wrong"),
		"no STARTTLS":       send(&fakeRelay{cert: cert}, pool, "right"),
		"untrusted cert":    send(&fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert}, otherPool, "right"),
		"nothing listening": Send(context.Background(), relayTo("127.0.0.1:1", pool, "starttls", "", ""), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n")),
	} {
		if !errors.Is(err, ErrRelay) {
			t.Errorf("%s: %v is not marked as the relay's", name, err)
		}
	}
	err := send(&fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert}, pool, "wrong")
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 535 || !strings.HasPrefix(err.Error(), "relay refused the login: 535 ") {
		t.Errorf("a refused login lost the relay's reply: %v", err)
	}
	if err := send(&fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert, rejectRcpt: true}, pool, "right"); err == nil || errors.Is(err, ErrRelay) {
		t.Errorf("a refused recipient = %v, want an error about the message", err)
	}
}

func TestSendCountsAMessageTheRelayTookAsSent(t *testing.T) {
	cert, pool := newCert(t)
	f := &fakeRelay{offerStartTLS: true, user: "apikey", pass: "right", cert: cert, failQuit: true}
	if err := Send(context.Background(), relayTo(f.start(t), pool, "starttls", "apikey", "right"), "paddock@example.com", []string{"admin@example.org"}, []byte("x\r\n")); err != nil {
		t.Errorf("a message the relay accepted = %v; sending it again would deliver it twice", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.data != "x" {
		t.Errorf("relay got %q", f.data)
	}
}

func TestTestMessage(t *testing.T) {
	now := time.Date(2026, 12, 17, 18, 30, 0, 0, time.UTC)
	msg := string(TestMessage("paddock@panel.example.com", "admin@example.org", "panel.example.com", now))
	for _, want := range []string{"From: paddock@panel.example.com\r\n", "To: admin@example.org\r\n", "Subject: Paddock test message\r\n",
		"Date: Thu, 17 Dec 2026 18:30:00 +0000\r\n", "Message-ID: <", "@panel.example.com>\r\n", "Content-Type: text/plain; charset=utf-8\r\n", "\r\n\r\n"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(strings.ReplaceAll(msg, "\r\n", ""), "\n") {
		t.Error("message has a bare LF")
	}
}
