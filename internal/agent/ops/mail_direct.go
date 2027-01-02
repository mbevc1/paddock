package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	// MailDirectInterval is how often the agent reads the firewall's mail connection counters.
	// Loading the rules resets them, which loses at most the interval before and after.
	MailDirectInterval = time.Minute
	// mailDirectDays is how many days of counts are kept, today included.
	mailDirectDays = 30
)

// MailDirectView is how many connections a site opened to outside mail servers itself, past the
// gateway. They are encrypted, so what they carried is not known.
type MailDirectView struct {
	Ports []MailDirectPort `json:"ports"`
	// Days is how many days Total spans, today included; days are in UTC.
	Days int `json:"days"`
}

// MailDirectPort is a site's connections to one mail port.
type MailDirectPort struct {
	Port  int   `json:"port"`
	Today int64 `json:"today"`
	Total int64 `json:"total"`
}

func registerMailDirect(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.mail.direct", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadServed(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		counts, err := store.MailDirectFor(ctx, validate.VhostUIDBase+sv.N, h.now())
		if err != nil {
			return nil, err
		}
		v := MailDirectView{Ports: []MailDirectPort{}, Days: mailDirectDays}
		for _, c := range counts {
			v.Ports = append(v.Ports, MailDirectPort{Port: c.Port, Today: c.Today, Total: c.Total})
		}
		return v, nil
	}})
}

// MailDirectLoop runs ReadMailDirect every interval until ctx ends, logging a failure once
// until it changes.
func MailDirectLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	last := ""
	for {
		msg := ""
		if err := ReadMailDirect(ctx, store, h); err != nil && ctx.Err() == nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			log.Error("counting sites' direct mail connections failed", "err", msg)
		}
		last = msg
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// ReadMailDirect adds what the firewall's mail connection counters grew by to today's counts.
func ReadMailDirect(ctx context.Context, store *state.Store, h *Host) error {
	res, err := h.Run.Run(ctx, []string{nft, "-j", "list", "set", "inet", "paddock", render.MailCounters}, system.Opts{})
	if err != nil {
		return err
	}
	counters, err := parseMailCounters(res.Stdout)
	if err != nil {
		return err
	}
	return store.AddMailDirect(ctx, counters, h.now(), h.now().AddDate(0, 0, 1-mailDirectDays))
}

// parseMailCounters reads nft's JSON listing of the counter set.
func parseMailCounters(out []byte) ([]state.MailCounter, error) {
	var listing struct {
		Objects []struct {
			Set *struct {
				Elem []struct {
					Elem struct {
						Val struct {
							Concat []int `json:"concat"`
						} `json:"val"`
						Counter *struct {
							Packets int64 `json:"packets"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listing); err != nil {
		return nil, fmt.Errorf("reading nft's listing: %w", err)
	}
	var counters []state.MailCounter
	found := false
	for _, o := range listing.Objects {
		if o.Set == nil {
			continue
		}
		found = true
		for _, e := range o.Set.Elem {
			if len(e.Elem.Val.Concat) != 2 || e.Elem.Counter == nil {
				return nil, fmt.Errorf("nft's listing has an entry that is no counter")
			}
			counters = append(counters, state.MailCounter{UID: e.Elem.Val.Concat[0], Port: e.Elem.Val.Concat[1], Count: e.Elem.Counter.Packets})
		}
	}
	if !found {
		return nil, fmt.Errorf("nft's listing has no set")
	}
	return counters, nil
}
