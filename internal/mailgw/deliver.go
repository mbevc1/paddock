package mailgw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/textproto"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/mailer"
)

// retryAfter is how long a message waits after each failed attempt; the last step repeats.
var retryAfter = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour}

const (
	// giveUpAfter is how long a message may wait for the relay to take it.
	giveUpAfter = 24 * time.Hour
	// limitWait is how long a message whose owner is over a limit waits before it is looked at again.
	limitWait = 5 * time.Minute
	// batch bounds the messages one pass sends.
	batch = 50
	// limitReason starts the reason of a message held by its owner's limit; Summary counts
	// those by it.
	limitReason = "waiting: the owner's limit"
)

// Gateway sends queued messages through the relay the configuration names.
type Gateway struct {
	Store  *Store
	Config func() Config
	Send   func(ctx context.Context, r mailer.Relay, from string, to []string, msg []byte) error
	Now    func() time.Time
	Log    *slog.Logger

	mu    sync.Mutex
	relay RelayState
}

// RelayState is what the gateway last saw of the relay: the last failure to reach or log in
// to it, and the last time it took a message. The relay works again when OKAt is after ErrorAt.
type RelayState struct {
	Error   string    `json:"error,omitempty"`
	ErrorAt time.Time `json:"error_at"`
	OKAt    time.Time `json:"ok_at"`
}

// RelayState returns what the gateway last saw of the relay.
func (g *Gateway) RelayState() RelayState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.relay
}

func (g *Gateway) log() *slog.Logger {
	if g.Log == nil {
		return slog.Default()
	}
	return g.Log
}

// Deliver sends the messages that are due. An owner over a limit keeps their messages waiting.
func (g *Gateway) Deliver(ctx context.Context) error {
	cfg := g.Config()
	if cfg.Relay == nil {
		return nil
	}
	now := g.Now()
	due, err := g.Store.Due(ctx, now, batch)
	if err != nil {
		return err
	}
	relay := mailer.Relay{Host: cfg.Relay.Host, Port: cfg.Relay.Port, TLS: cfg.Relay.TLS,
		Username: cfg.Relay.Username, Password: cfg.Relay.Password, HeloName: cfg.Relay.HeloName}
	for _, q := range due {
		site, ok := cfg.SiteByID(q.Site)
		if !ok || !site.Enabled {
			if err := g.Store.Failed(ctx, q.ID, "mail is off for this site", now); err != nil {
				return err
			}
			continue
		}
		if why, err := g.overLimit(ctx, cfg.Owner(q.OwnerID), now); err != nil {
			return err
		} else if why != "" {
			if err := g.Store.Defer(ctx, q.ID, now.Add(limitWait), why); err != nil {
				return err
			}
			continue
		}
		sendErr := g.Send(ctx, relay, q.From, q.Recipients, q.Data)
		now = g.Now()
		relayDown := errors.Is(sendErr, mailer.ErrRelay)
		g.mu.Lock()
		switch {
		case sendErr == nil:
			g.relay.OKAt = now
		case relayDown:
			g.relay.Error, g.relay.ErrorAt = sendErr.Error(), now
		}
		g.mu.Unlock()
		switch {
		case sendErr == nil:
			err = g.Store.Sent(ctx, q.ID, now)
		case permanent(sendErr):
			g.log().Info("relay refused a message", "id", q.ID, "site", q.Site, "err", sendErr)
			err = g.Store.Failed(ctx, q.ID, sendErr.Error(), now)
		case now.Sub(q.QueuedAt) >= giveUpAfter:
			err = g.Store.Failed(ctx, q.ID, "gave up after 24 hours: "+sendErr.Error(), now)
		default:
			wait := retryAfter[min(q.Attempts, len(retryAfter)-1)]
			err = g.Store.Retry(ctx, q.ID, now.Add(wait), sendErr.Error())
		}
		if err != nil {
			return err
		}
		if relayDown {
			// The other messages would only fail the same way; they wait for the next pass.
			return nil
		}
	}
	return nil
}

// overLimit says which of the owner's limits, if any, stops another message now.
func (g *Gateway) overLimit(ctx context.Context, o Owner, now time.Time) (string, error) {
	hour, err := g.Store.SentSince(ctx, o.ID, now.Add(-time.Hour))
	if err != nil {
		return "", err
	}
	if hour >= o.PerHour {
		return fmt.Sprintf(limitReason+" of %d messages an hour is reached", o.PerHour), nil
	}
	day, err := g.Store.SentSince(ctx, o.ID, now.Add(-24*time.Hour))
	if err != nil {
		return "", err
	}
	if day >= o.PerDay {
		return fmt.Sprintf(limitReason+" of %d messages a day is reached", o.PerDay), nil
	}
	return "", nil
}

// permanent says the relay refused a message for good, with a 5xx reply.
func permanent(err error) bool {
	if errors.Is(err, mailer.ErrRelay) {
		return false
	}
	var te *textproto.Error
	return errors.As(err, &te) && te.Code >= 500 && te.Code < 600
}
