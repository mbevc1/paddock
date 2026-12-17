package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/mbevc1/paddock/internal/mailer"
	"github.com/mbevc1/paddock/internal/mailgw"
)

const (
	// mailConfigCheck is how often the gateway looks for a new configuration.
	mailConfigCheck = 5 * time.Second
	// mailDeliverEvery is how often the gateway sends what is due when nothing new arrives.
	mailDeliverEvery = 30 * time.Second
	// mailMaxPerUID bounds one site's connections at once.
	mailMaxPerUID = 4
	// mailRetentionDays applies when the configuration sets no retention.
	mailRetentionDays = 30
)

// sendmailSocket and sendmailStdin are where sendmail hands a message on and reads it from;
// tests replace them.
var (
	sendmailSocket           = mailgw.SocketPath
	sendmailStdin  io.Reader = os.Stdin
)

// mailgwPeerUID replaces SO_PEERCRED for the gateway when set; tests run as root set it, as
// the gateway takes root for the agent asking for a log.
var mailgwPeerUID func(*net.UnixConn) (uint32, error)

// argsFor returns the command line run takes: called by the name sendmail, as PHP runs it
// through its link, the binary is paddock sendmail.
func argsFor(osArgs []string) []string {
	if filepath.Base(osArgs[0]) == "sendmail" {
		return append([]string{"sendmail"}, osArgs[1:]...)
	}
	return osArgs[1:]
}

// runSendmail hands the message on stdin to the mail gateway. Its options are sendmail's,
// which the gateway checks.
func runSendmail(ctx context.Context, args []string, stdout, _ io.Writer) error {
	if len(args) == 1 && wantsHelp(args) {
		_, err := io.WriteString(stdout, "Usage: paddock sendmail [-t] [-i] [-f SENDER] < MESSAGE\n\n"+
			"Hand a message to the mail gateway, as PHP's mail() does through "+mailgw.SendmailPath+".\n"+
			"Recipients come from the To, Cc and Bcc headers.\n")
		if err != nil {
			return err
		}
		return flag.ErrHelp
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	_, err := mailgw.Submit(ctx, sendmailSocket, args, sendmailStdin)
	return err
}

func runMailgw(ctx context.Context, args []string, _, stderr io.Writer) error {
	fset := newFlags("mailgw", "paddock mailgw [-config FILE] [-socket PATH] [-db FILE]",
		"Run the mail gateway (as user paddock-mail): take sites' mail from sendmail, check it, and send it through the relay.", stderr)
	config := fset.String("config", mailgw.ConfigPath, "configuration the agent writes")
	socket := fset.String("socket", mailgw.SocketPath, "socket sendmail connects to")
	dbPath := fset.String("db", mailgw.DBPath, "queue and log database")
	if err := parseArgs(fset, args); err != nil {
		return err
	}
	if fset.NArg() != 0 {
		fset.Usage()
		return errors.New("mailgw takes no arguments")
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))

	store, err := mailgw.OpenStore(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	var cur atomic.Pointer[mailgw.Config]
	var loaded time.Time
	load := func() {
		fi, err := os.Stat(*config)
		if err != nil {
			if cur.Load() == nil {
				log.Warn("no mail gateway configuration yet; no site may send", "path", *config, "err", err)
				cur.Store(&mailgw.Config{})
			}
			return
		}
		if !fi.ModTime().After(loaded) && cur.Load() != nil {
			return
		}
		c, err := mailgw.LoadConfig(*config)
		if err != nil {
			log.Error("reading the mail gateway configuration failed; keeping the last one", "err", err)
			if cur.Load() == nil {
				cur.Store(&mailgw.Config{})
			}
			return
		}
		loaded = fi.ModTime()
		cur.Store(&c)
	}
	load()

	if fi, err := os.Lstat(*socket); err == nil && fi.Mode().Type() == fs.ModeSocket {
		if err := os.Remove(*socket); err != nil {
			return err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: *socket, Net: "unix"})
	if err != nil {
		return err
	}
	// Every site may connect; the gateway knows each caller by its uid and refuses the rest.
	if err := os.Chmod(*socket, 0o666); err != nil { // #nosec G302 -- callers are checked by uid.
		_ = ln.Close()
		return err
	}

	g := &mailgw.Gateway{Store: store, Config: func() mailgw.Config { return *cur.Load() }, Send: mailer.Send, Now: time.Now, Log: log}
	kick := make(chan struct{}, 1)
	go func() {
		check := time.NewTicker(mailConfigCheck)
		send := time.NewTicker(mailDeliverEvery)
		defer check.Stop()
		defer send.Stop()
		var pruned time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-check.C:
				load()
				continue
			case <-kick:
			case <-send.C:
			}
			if err := g.Deliver(ctx); err != nil && ctx.Err() == nil {
				log.Error("sending mail failed", "err", err)
			}
			if time.Since(pruned) > 24*time.Hour {
				days := cur.Load().RetentionDays
				if days <= 0 {
					days = mailRetentionDays
				}
				if _, err := store.Prune(ctx, time.Now().AddDate(0, 0, -days)); err != nil && ctx.Err() == nil {
					log.Error("pruning the mail log failed", "err", err)
				}
				pruned = time.Now()
			}
		}
	}()
	log.Info("mail gateway listening", "socket", *socket)
	srv := &mailgw.Server{Gateway: g, MaxPerUID: mailMaxPerUID, Kick: kick, PeerUID: mailgwPeerUID}
	if err := srv.Serve(ctx, ln); ctx.Err() == nil {
		return err
	}
	return nil
}
