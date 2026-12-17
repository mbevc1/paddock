package ops

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

// What the gateway holds every message and its queue to.
const (
	mailMaxBytes      = 10 << 20
	mailMaxRecipients = 50
	mailMaxQueued     = 10000
	mailRetentionDays = 30
)

// mailConfigMode lets group paddock-mail read the relay password and nobody else but root.
const mailConfigMode = 0o640

// MailConfig builds the gateway's configuration from the agent's state. Every PHP site is
// listed; one may send only while its mail is on, it is active and its owner is enabled.
func MailConfig(ctx context.Context, store *state.Store, heloName string) (mailgw.Config, error) {
	c := mailgw.Config{
		Sites:         []mailgw.Site{},
		Owners:        []mailgw.Owner{},
		Limits:        mailgw.Limits{MaxBytes: mailMaxBytes, MaxRecipients: mailMaxRecipients},
		MaxQueued:     mailMaxQueued,
		RetentionDays: mailRetentionDays,
	}
	relay, err := store.MailRelay(ctx)
	if err != nil {
		return c, err
	}
	if relay.Host != "" {
		c.Relay = &mailgw.Relay{Host: relay.Host, Port: relay.Port, TLS: relay.TLS,
			Username: relay.Username, Password: relay.Password, HeloName: heloName}
	}
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return c, err
	}
	disabled := map[int64]bool{}
	for _, o := range owners {
		disabled[o.ID] = o.Disabled
		l, err := store.GetLimits(ctx, o.ID)
		if err != nil {
			return c, err
		}
		c.Owners = append(c.Owners, mailgw.Owner{ID: o.ID, PerHour: l.MaxMailPerHour, PerDay: l.MaxMailPerDay})
	}
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return c, err
	}
	for _, v := range vhosts {
		if v.IsRedirect() || v.UID <= 0 {
			continue
		}
		domains, err := store.Domains(ctx, v.N)
		if err != nil {
			return c, err
		}
		if len(domains) == 0 {
			continue
		}
		s := mailgw.Site{UID: uint32(v.UID), ID: v.ID, OwnerID: v.OwnerID, // #nosec G115 -- UIDs are positive and below 2^32.
			Enabled: v.MailEnabled && v.Status == state.VhostActive && !disabled[v.OwnerID]}
		for _, d := range domains {
			s.Domains = append(s.Domains, d.Name)
		}
		c.Sites = append(c.Sites, s)
	}
	return c, nil
}

// WriteMailConfig writes the gateway's configuration when it differs from the file. Without
// group paddock-mail (MailGID 0) there is no gateway to read it, so nothing is written.
func (h *Host) WriteMailConfig(ctx context.Context, store *state.Store) error {
	if h.MailGID == 0 {
		return nil
	}
	h.mailMu.Lock()
	defer h.mailMu.Unlock()
	c, err := MailConfig(ctx, store, h.PanelHost)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	_, err = h.Files.Write(render.File{Path: mailgw.ConfigPath, Data: append(b, '\n'), Mode: mailConfigMode, GID: h.MailGID})
	return err
}

// MailConfigHook returns what the agent server runs after each change: it keeps the gateway's
// configuration current and logs a failure, which the next change retries.
func (h *Host) MailConfigHook(store *state.Store, log *slog.Logger) func(context.Context) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return func(ctx context.Context) {
		if err := h.WriteMailConfig(context.WithoutCancel(ctx), store); err != nil {
			log.Error("writing the mail gateway configuration failed", "err", err)
		}
	}
}
