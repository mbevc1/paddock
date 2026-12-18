package ops

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	// mailSummaryWindow is what the panel's mail counts cover.
	mailSummaryWindow = 24 * time.Hour
	// mailBurstFailed refused messages from one site within mailBurstWindow suggest a hacked
	// script sending spam.
	mailBurstFailed = 10
	mailBurstWindow = time.Hour
	// mailGatewayGrace is how long the gateway may not answer before admins are told. An
	// upgrade restarts it and its socket is missing for seconds, so only a gateway still down
	// at the next check, a MailAlertInterval later, is reported.
	mailGatewayGrace = 30 * time.Second
	// MailAlertInterval is how often the agent looks for mail alerts.
	MailAlertInterval = time.Minute
)

// MailSummaryView is the mail gateway's state for admins. Gateway says why the gateway could
// not be asked, empty when it answered; the counts cover the last 24 hours, and Queued and
// Held the messages waiting now.
type MailSummaryView struct {
	Gateway  string               `json:"gateway,omitempty"`
	RelaySet bool                 `json:"relay_set"`
	Relay    mailgw.RelayState    `json:"relay"`
	Queued   int                  `json:"queued"`
	Held     int                  `json:"held"`
	Sent     int                  `json:"sent"`
	Failed   int                  `json:"failed"`
	Sites    []mailgw.SiteSummary `json:"sites"`
}

func registerMailSummary(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "mail.summary", Class: agent.ClassOwner, Collab: agent.CollabNo, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		if c.Actor != nil && c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin sees the mail gateway's state")
		}
		relay, err := store.MailRelay(ctx)
		if err != nil {
			return nil, err
		}
		v := MailSummaryView{RelaySet: relay.Host != "", Sites: []mailgw.SiteSummary{}}
		// A gateway that does not answer is part of its state, which the panel shows.
		sum, qerr := mailgw.QuerySummary(ctx, h.mailSocket(), mailgw.SummaryQuery{Since: h.now().Add(-mailSummaryWindow)})
		if qerr != nil {
			v.Gateway = qerr.Error()
		} else {
			v.Relay, v.Sites = sum.Relay, sum.Sites
		}
		for _, s := range v.Sites {
			v.Queued += s.Queued
			v.Held += s.Held
			v.Sent += s.Sent
			v.Failed += s.Failed
		}
		return v, nil
	}})
	r.Register(agent.Op{Name: "vhost.mail.summary", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		sum, err := mailgw.QuerySummary(ctx, h.mailSocket(), mailgw.SummaryQuery{Since: h.now().Add(-mailSummaryWindow), Site: sv.ID})
		if err != nil {
			return nil, api.Errorf(api.CodeApplyFailed, "reading the mail counts failed: %v", err)
		}
		if len(sum.Sites) > 0 {
			return sum.Sites[0], nil
		}
		return mailgw.SiteSummary{Site: sv.ID, OwnerID: sv.OwnerID}, nil
	}})
}

// registerMailCounts adds vhost.mail.counts: each site's mail in the last 24 hours, for the
// sites the caller sees in vhost.list.
func registerMailCounts(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.mail.counts", Class: agent.ClassOwner, Collab: agent.CollabFiltered, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := args.OwnerID
		if c.Actor.Role == api.RoleOwner {
			owner = c.Actor.OwnerID
		}
		vhosts, err := store.ListVhosts(ctx, owner)
		if err != nil {
			return nil, err
		}
		granted, err := grantFilter(ctx, store, c.Actor)
		if err != nil {
			return nil, err
		}
		visible := map[string]bool{}
		for _, sv := range vhosts {
			if granted == nil || granted(sv.N) {
				visible[sv.ID] = true
			}
		}
		sum, err := mailgw.QuerySummary(ctx, h.mailSocket(), mailgw.SummaryQuery{Since: h.now().Add(-mailSummaryWindow)})
		if err != nil {
			return nil, api.Errorf(api.CodeApplyFailed, "reading the mail counts failed: %v", err)
		}
		out := []mailgw.SiteSummary{}
		for _, s := range sum.Sites {
			if visible[s.Site] {
				out = append(out, s)
			}
		}
		return out, nil
	}})
}

// MailAlertLoop looks for mail alerts every interval until ctx ends.
func MailAlertLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := checkMail(ctx, store, h); err != nil && ctx.Err() == nil {
			log.Error("checking mail alerts failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// checkMail raises each mail alert once, when it starts, and remembers it until it clears:
// the gateway unreachable, the relay failing, an owner's limits holding messages, and a site
// with a burst of refused messages. The relay and gateway alerts also say when they clear.
func checkMail(ctx context.Context, store *state.Store, h *Host) error {
	stored, err := store.MailAlerts(ctx)
	if err != nil {
		return err
	}
	relay, err := store.MailRelay(ctx)
	if err != nil {
		return err
	}
	var events []state.Event
	next := state.MailAlerts{}
	sum, qerr := mailgw.QuerySummary(ctx, h.mailSocket(), mailgw.SummaryQuery{Since: h.now().Add(-mailBurstWindow)})
	if qerr != nil {
		// Nothing is known of the relay or the sites; their alerts stay as they were.
		next = stored
		if next.GatewayDownSince.IsZero() {
			next.GatewayDownSince = h.now()
		}
		if !stored.Gateway && h.now().Sub(next.GatewayDownSince) >= mailGatewayGrace {
			next.Gateway = true
			events = append(events, state.Event{Kind: state.EventMailGatewayDown,
				Message: "the mail gateway cannot be reached, so sites cannot send mail: " + qerr.Error()})
		}
	} else {
		if stored.Gateway {
			events = append(events, state.Event{Kind: state.EventMailGatewayUp, Message: "the mail gateway answers again"})
		}
		rs := sum.Relay
		failing := relay.Host != "" && rs.Error != "" && rs.ErrorAt.After(rs.OKAt)
		working := !rs.OKAt.IsZero() && !rs.OKAt.Before(rs.ErrorAt)
		switch {
		case failing:
			next.Relay = true
			if !stored.Relay {
				events = append(events, state.Event{Kind: state.EventMailRelayFailing,
					Message: "the mail relay fails, so sites' messages wait: " + rs.Error})
			}
		case stored.Relay && working:
			events = append(events, state.Event{Kind: state.EventMailRelayOK, Message: "the mail relay takes messages again"})
		case stored.Relay && relay.Host != "":
			// A restarted gateway has not tried the relay yet.
			next.Relay = true
		}
		held := map[int64]int{}
		for _, s := range sum.Sites {
			held[s.OwnerID] += s.Held
			if s.Failed < mailBurstFailed {
				continue
			}
			next.Sites = append(next.Sites, s.Site)
			if !slices.Contains(stored.Sites, s.Site) {
				e, err := refusedEvent(ctx, store, s)
				if err != nil {
					return err
				}
				events = append(events, e)
			}
		}
		for owner, n := range held {
			if n == 0 {
				continue
			}
			next.Owners = append(next.Owners, owner)
			if !slices.Contains(stored.Owners, owner) {
				msg := fmt.Sprintf("%d messages from your sites wait: the owner's mail limit is reached", n)
				if n == 1 {
					msg = "1 message from your sites waits: the owner's mail limit is reached"
				}
				events = append(events, state.Event{Kind: state.EventMailLimit, OwnerID: owner, Message: msg})
			}
		}
		slices.Sort(next.Owners)
	}
	var errs []error
	for _, e := range events {
		if _, err := store.AppendEvent(ctx, e); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		// Keep the alerts as they were, so the next check raises them again.
		return errors.Join(errs...)
	}
	if !next.Equal(stored) {
		return store.SetMailAlerts(ctx, next)
	}
	return nil
}

func refusedEvent(ctx context.Context, store *state.Store, s mailgw.SiteSummary) (state.Event, error) {
	e := state.Event{Kind: state.EventMailRefused, OwnerID: s.OwnerID,
		Message: fmt.Sprintf("%d messages from %s were refused in the last hour; check the site for a hacked script", s.Failed, s.Site)}
	// Only a site ID the agent can read names a vhost and its domain.
	if n, idErr := validate.VhostID(s.Site); idErr == nil {
		e.VhostN = n
		domains, err := store.Domains(ctx, n)
		if err != nil {
			return e, err
		}
		if len(domains) > 0 {
			e.Message = fmt.Sprintf("%d messages from %s were refused in the last hour; check the site for a hacked script", s.Failed, domains[0].Name)
		}
	}
	return e, nil
}
