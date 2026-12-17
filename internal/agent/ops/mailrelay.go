package ops

import (
	"context"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailer"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// relayTestTimeout bounds a test message, which the panel waits for.
const relayTestTimeout = 30 * time.Second

// MailRelayView is the SMTP relay Paddock sends mail through. The password never leaves the
// agent; PasswordSet says whether one is stored.
type MailRelayView struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLS         string `json:"tls"`
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set"`
	From        string `json:"from"`
}

// MailRelayArgs are the arguments of mail.relay.set. An empty Host turns the relay off. An
// empty Password keeps the stored one while the username stays the same.
type MailRelayArgs struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TLS      string `json:"tls"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
}

// MailRelayTestArgs are the arguments of mail.relay.test.
type MailRelayTestArgs struct {
	To string `json:"to"`
}

func registerMailRelay(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "mail.relay.get", Class: agent.ClassOwner, Collab: agent.CollabNo, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		if c.Actor != nil && c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin sees the mail relay")
		}
		m, err := store.MailRelay(ctx)
		return MailRelayView{Host: m.Host, Port: m.Port, TLS: m.TLS, Username: m.Username, PasswordSet: m.Password != "", From: m.From}, err
	}})
	r.Register(agent.Op{Name: "mail.relay.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[MailRelayArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setMailRelay(ctx, store, args)
	}})
	r.Register(agent.Op{Name: "mail.relay.test", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[MailRelayTestArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, testMailRelay(ctx, store, h, args.To)
	}})
}

func setMailRelay(ctx context.Context, store *state.Store, args MailRelayArgs) error {
	if args.Host == "" {
		return store.SetMailRelay(ctx, state.MailRelay{Port: 587, TLS: validate.MailTLSStartTLS})
	}
	old, err := store.MailRelay(ctx)
	if err != nil {
		return err
	}
	password := args.Password
	if password == "" && args.Username != "" {
		if args.Username != old.Username || old.Password == "" {
			return api.Errorf(api.CodeInvalidArgument, "give the relay password for %s", args.Username)
		}
		password = old.Password
	}
	host, from, err := validate.MailRelay(args.Host, args.Port, args.TLS, args.Username, password, args.From)
	if err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	return store.SetMailRelay(ctx, state.MailRelay{Host: host, Port: args.Port, TLS: args.TLS, Username: args.Username, Password: password, From: from})
}

// testMailRelay sends a short message through the stored relay. A relay that refuses it is
// reported with its own reply, which names no password.
func testMailRelay(ctx context.Context, store *state.Store, h *Host, to string) error {
	rcpt, err := validate.Email(to)
	if err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	m, err := store.MailRelay(ctx)
	if err != nil {
		return err
	}
	if m.Host == "" {
		return api.Errorf(api.CodeConflict, "no mail relay is set")
	}
	ctx, cancel := context.WithTimeout(ctx, relayTestTimeout)
	defer cancel()
	relay := mailer.Relay{Host: m.Host, Port: m.Port, TLS: m.TLS, Username: m.Username, Password: m.Password, HeloName: h.PanelHost}
	msg := mailer.TestMessage(m.From, rcpt, h.PanelHost, h.now())
	if err := h.sendMail(ctx, relay, m.From, []string{rcpt}, msg); err != nil {
		return api.Errorf(api.CodeApplyFailed, "test message not sent: %v", err)
	}
	return nil
}
