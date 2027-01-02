package ops

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	// MailBlockedInterval is how often the agent reads new blocked attempts from the kernel log.
	MailBlockedInterval = time.Minute
	// mailBlockedDays is how long blocked attempts are kept.
	mailBlockedDays = 30
	// mailBlockedShown bounds the attempts vhost.mail.blocked returns.
	mailBlockedShown = 20
	// mailBlockedFirstRead bounds the lines read before any cursor is stored.
	mailBlockedFirstRead = 1000
	// mailBlockedPrefix starts the kernel log lines of render.NFTables' log rule.
	mailBlockedPrefix = "paddock-smtp-blocked: "
)

var blockedField = regexp.MustCompile(`\b(DST|DPT|UID)=(\S+)`)

// MailBlockedView is a site's recent connections to port 25 that the firewall refused.
type MailBlockedView struct {
	Attempts []MailBlockedAttempt `json:"attempts"`
	// Total counts the attempts kept, which span the last Days days.
	Total int `json:"total"`
	Days  int `json:"days"`
}

// MailBlockedAttempt is one refused connection.
type MailBlockedAttempt struct {
	At      time.Time `json:"at"`
	Address string    `json:"address"`
	Port    int       `json:"port"`
}

func registerMailBlocked(r *agent.Registry, store *state.Store) {
	r.Register(agent.Op{Name: "vhost.mail.blocked", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadServed(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		rows, total, err := store.MailBlockedFor(ctx, validate.VhostUIDBase+sv.N, mailBlockedShown)
		if err != nil {
			return nil, err
		}
		v := MailBlockedView{Attempts: []MailBlockedAttempt{}, Total: total, Days: mailBlockedDays}
		for _, r := range rows {
			v.Attempts = append(v.Attempts, MailBlockedAttempt{At: r.At, Address: r.Address, Port: r.Port})
		}
		return v, nil
	}})
}

// MailBlockedLoop runs ReadMailBlocked every interval until ctx ends.
func MailBlockedLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := ReadMailBlocked(ctx, store, h); err != nil && ctx.Err() == nil {
			log.Error("reading blocked mail connections failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// ReadMailBlocked records the firewall's log lines for refused port 25 connections written
// since the last read, for vhost and owner account UIDs only.
func ReadMailBlocked(ctx context.Context, store *state.Store, h *Host) error {
	after, err := store.MailBlockedCursor(ctx)
	if err != nil {
		return err
	}
	if !journalCursor.MatchString(after) {
		after = ""
	}
	res, err := readKernelBlocked(ctx, h, after)
	if err != nil && after != "" {
		// A cursor journalctl cannot seek to would fail every read; the newest lines are read
		// again instead, and the ones already stored are ignored.
		h.logger().Warn("reading blocked mail connections from the stored cursor failed; reading the newest lines", "err", err)
		after = ""
		res, err = readKernelBlocked(ctx, h, "")
	}
	if err != nil {
		return err
	}
	var rows []state.MailBlocked
	cursor := after
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var e struct {
			Cursor  string          `json:"__CURSOR"`
			At      string          `json:"__REALTIME_TIMESTAMP"`
			Message json.RawMessage `json:"MESSAGE"`
		}
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		if journalCursor.MatchString(e.Cursor) {
			cursor = e.Cursor
		}
		var msg string
		if json.Unmarshal(e.Message, &msg) != nil {
			continue
		}
		us, err := strconv.ParseInt(e.At, 10, 64)
		if err != nil {
			continue
		}
		if r, ok := parseMailBlocked(msg); ok {
			r.At = time.UnixMicro(us).UTC()
			rows = append(rows, r)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if cursor == after && len(rows) == 0 {
		return nil
	}
	if err := store.AddMailBlocked(ctx, rows, cursor, h.now().AddDate(0, 0, -mailBlockedDays)); err != nil {
		return err
	}
	return alertOwnerAccounts(ctx, store, h, rows)
}

// alertOwnerAccounts tells admins, once a day per account, about an owner account's attempt.
// Its SFTP-only login cannot open such a connection, so one means its SSH settings were widened
// or something runs as it that should not.
func alertOwnerAccounts(ctx context.Context, store *state.Store, h *Host, rows []state.MailBlocked) error {
	done := map[int]bool{}
	for _, r := range rows {
		if r.UID <= validate.OwnerUIDBase || done[r.UID] {
			continue
		}
		done[r.UID] = true
		id := int64(r.UID - validate.OwnerUIDBase)
		account, _, err := validate.OwnerAccount(id)
		if err != nil {
			continue
		}
		if o, err := store.GetOwner(ctx, id); err == nil {
			account += " (" + o.Name + ")"
		}
		msg := "owner account " + account + " tried to reach a mail server on port 25 directly, and the firewall refused it. " +
			"An SFTP-only account cannot do this, so check its SSH settings and what runs as it."
		seen, err := store.EventRecorded(ctx, state.EventMailOwnerBlocked, msg, h.now().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if !seen {
			if _, err := store.AppendEvent(ctx, state.Event{Time: h.now(), Kind: state.EventMailOwnerBlocked, Message: msg}); err != nil {
				return err
			}
		}
	}
	return nil
}

// readKernelBlocked runs journalctl for the firewall's lines after cursor, or the newest ones
// without it. Nothing matching gives empty output.
func readKernelBlocked(ctx context.Context, h *Host, cursor string) (system.Result, error) {
	argv := []string{journalctl, "_TRANSPORT=kernel", "--grep=^" + mailBlockedPrefix, "--output=json",
		"--output-fields=MESSAGE", "--no-pager", "--quiet"}
	if cursor != "" {
		argv = append(argv, "--after-cursor="+cursor)
	} else {
		argv = append(argv, "--lines="+strconv.Itoa(mailBlockedFirstRead))
	}
	res, err := h.Run.Run(ctx, argv, system.Opts{})
	// journalctl exits 1 without a word when nothing matches.
	var exitErr *system.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode == 1 && strings.TrimSpace(exitErr.Stderr) == "" && len(bytes.TrimSpace(res.Stdout)) == 0 {
		return system.Result{}, nil
	}
	return res, err
}

// parseMailBlocked reads the destination, port and UID from one log line.
func parseMailBlocked(msg string) (state.MailBlocked, bool) {
	if !strings.HasPrefix(msg, mailBlockedPrefix) {
		return state.MailBlocked{}, false
	}
	var r state.MailBlocked
	for _, m := range blockedField.FindAllStringSubmatch(msg, -1) {
		switch m[1] {
		case "DST":
			a, err := netip.ParseAddr(m[2])
			if err != nil {
				return state.MailBlocked{}, false
			}
			r.Address = a.String()
		case "DPT":
			r.Port, _ = strconv.Atoi(m[2])
		case "UID":
			r.UID, _ = strconv.Atoi(m[2])
		}
	}
	vhost := r.UID > validate.VhostUIDBase && r.UID <= validate.VhostUIDBase+validate.MaxVhostNumber
	account := r.UID > validate.OwnerUIDBase && r.UID <= validate.OwnerUIDBase+validate.MaxOwnerAccountID
	return r, r.Address != "" && r.Port > 0 && (vhost || account)
}
