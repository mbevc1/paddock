package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/mailgw"
)

// siteUID is the uid the gateway sees for this process: its own, from SO_PEERCRED, except
// as root, which the gateway takes for the agent, so a site's uid is reported instead.
func siteUID(t *testing.T) uint32 {
	t.Helper()
	if os.Getuid() != 0 {
		return uint32(os.Getuid())
	}
	const site = 1000000001
	mailgwPeerUID = func(*net.UnixConn) (uint32, error) { return site, nil }
	t.Cleanup(func() { mailgwPeerUID = nil })
	return site
}

// startGateway runs paddock mailgw on temporary paths with this process's user as a site's.
func startGateway(t *testing.T, enabled bool) string {
	t.Helper()
	dir := t.TempDir()
	cfg := mailgw.Config{
		Sites:  []mailgw.Site{{UID: siteUID(t), ID: "v00001", OwnerID: 3, Enabled: enabled, Domains: []string{"shop.example"}}},
		Owners: []mailgw.Owner{{ID: 3, PerHour: 100, PerDay: 500}},
		Limits: mailgw.Limits{MaxBytes: 1 << 20, MaxRecipients: 10},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "mailgw.json")
	if err := os.WriteFile(config, b, 0o600); err != nil {
		t.Fatal(err)
	}
	socket, db := filepath.Join(dir, "gateway.sock"), filepath.Join(dir, "mail.db")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var out, errOut strings.Builder
		_ = runMailgw(ctx, []string{"-config", config, "-socket", socket, "-db", db}, &out, &errOut)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 100; i++ {
		if fi, err := os.Stat(socket); err == nil && fi.Mode()&os.ModeSocket != 0 {
			if fi.Mode().Perm() != 0o666 {
				t.Errorf("socket mode = %v, want 0666", fi.Mode().Perm())
			}
			return socket
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the gateway did not listen")
	return ""
}

func useSendmail(t *testing.T, socket, input string) {
	t.Helper()
	oldSocket, oldStdin := sendmailSocket, sendmailStdin
	sendmailSocket, sendmailStdin = socket, strings.NewReader(input)
	t.Cleanup(func() { sendmailSocket, sendmailStdin = oldSocket, oldStdin })
}

func TestSendmailQueuesThroughTheGateway(t *testing.T) {
	socket := startGateway(t, true)
	useSendmail(t, socket, "From: a@shop.example\nTo: x@example.org\n\nhello\n")
	if code, _, errOut := runCLI(t, "sendmail", "-t", "-i"); code != 0 {
		t.Fatalf("sendmail = %d: %s", code, errOut)
	}
	useSendmail(t, socket, "From: a@bank.example\nTo: x@example.org\n\nhello\n")
	if code, _, errOut := runCLI(t, "sendmail", "-t", "-i"); code != 1 || !strings.Contains(errOut, "not at one of the site's domains") {
		t.Errorf("a foreign sender = %d: %s", code, errOut)
	}
}

func TestSendmailWithMailOff(t *testing.T) {
	socket := startGateway(t, false)
	useSendmail(t, socket, "From: a@shop.example\nTo: x@example.org\n\nhello\n")
	if code, _, errOut := runCLI(t, "sendmail"); code != 1 || !strings.Contains(errOut, "mail is off") {
		t.Errorf("sendmail with mail off = %d: %s", code, errOut)
	}
}

func TestSendmailWithoutAGateway(t *testing.T) {
	useSendmail(t, filepath.Join(t.TempDir(), "none.sock"), "From: a@shop.example\nTo: x@example.org\n\nhello\n")
	if code, _, errOut := runCLI(t, "sendmail"); code != 1 || !strings.Contains(errOut, "cannot reach the mail gateway") {
		t.Errorf("no gateway = %d: %s", code, errOut)
	}
}

func TestSendmailIsCalledByItsLinkName(t *testing.T) {
	if got := argsFor([]string{"/usr/libexec/paddock/sendmail", "-t", "-i"}); strings.Join(got, " ") != "sendmail -t -i" {
		t.Errorf("as sendmail: %q", got)
	}
	if got := argsFor([]string{"/usr/bin/paddock", "version"}); strings.Join(got, " ") != "version" {
		t.Errorf("as paddock: %q", got)
	}
}
