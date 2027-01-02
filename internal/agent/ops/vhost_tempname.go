package ops

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// TempDomainArgs sets the domain temporary names are made under; an empty Domain clears it.
type TempDomainArgs struct {
	Domain string `json:"domain"`
}

// TempDomainView is the domain temporary names are made under, empty when none is set.
type TempDomainView struct {
	Domain string `json:"domain"`
}

// VhostTempNameArgs turns a site's temporary name on or off.
type VhostTempNameArgs struct {
	VhostID string `json:"vhost_id"`
	On      bool   `json:"on"`
}

// tempLabelLen is the length of a temporary name's random label, about 50 random bits: too many
// to guess, though Certificate Transparency logs publish each name once it has a certificate.
const tempLabelLen = 10

func registerTempNames(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "tempdomain.get", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		d, err := store.TempDomain(ctx)
		return TempDomainView{Domain: d}, err
	}})
	r.Register(agent.Op{Name: "tempdomain.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[TempDomainArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setTempDomain(ctx, store, h, args.Domain)
	}})
	r.Register(agent.Op{Name: "vhost.tempname.set", Class: agent.ClassOwner, Collab: agent.CollabNo, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostTempNameArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setVhostTempName(ctx, store, h, c.Actor, args)
	}})
}

// setTempDomain sets the temporary domain after checking that no vhost and not the panel uses
// it or a name below it.
func setTempDomain(ctx context.Context, store *state.Store, h *Host, name string) error {
	if name != "" {
		d, err := validate.Domain(name)
		if err != nil {
			return invalidArg(err)
		}
		name = d
		if h.PanelHost != "" && (h.PanelHost == name || strings.HasSuffix(h.PanelHost, "."+name)) {
			return api.Errorf(api.CodeInvalidArgument, "%s holds the panel's hostname", name)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if name != "" {
		p, err := store.GetPMA(ctx)
		if err != nil {
			return err
		}
		if p.Hostname != "" && (p.Hostname == name || strings.HasSuffix(p.Hostname, "."+name)) {
			return api.Errorf(api.CodeConflict, "phpMyAdmin is served at %s", p.Hostname)
		}
		vhosts, err := store.ListVhosts(ctx, 0)
		if err != nil {
			return err
		}
		for _, sv := range vhosts {
			domains, err := store.Domains(ctx, sv.N)
			if err != nil {
				return err
			}
			for _, d := range domains {
				if d.Name == name || strings.HasSuffix(d.Name, "."+name) {
					return api.Errorf(api.CodeConflict, "vhost %s already uses %s", sv.ID, d.Name)
				}
			}
		}
	}
	err := store.SetTempDomain(ctx, name)
	if errors.Is(err, state.ErrConflict) {
		return api.Errorf(api.CodeConflict, "%v; turn their temporary names off first", err)
	}
	return err
}

// setVhostTempName gives a site a fresh temporary name, which the front then serves alone with
// a Let's Encrypt certificate of its own, or takes it away so the front serves the site's
// domains again.
func setVhostTempName(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostTempNameArgs) error {
	sv, err := loadServed(ctx, store, actor, args.VhostID)
	if err != nil {
		return err
	}
	sv, err = lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	if (sv.TempName != "") == args.On {
		return nil
	}
	name := ""
	if args.On {
		temp, err := store.TempDomain(ctx)
		if err != nil {
			return err
		}
		if temp == "" {
			return api.Errorf(api.CodeConflict, "no temporary domain is set; an admin sets one first")
		}
		c, err := store.GetCert(ctx, sv.N)
		if err != nil {
			return err
		}
		if c.Source != state.CertACME {
			return api.Errorf(api.CodeConflict, "vhost %s uses an uploaded certificate; switch it to Let's Encrypt first", sv.ID)
		}
		for range 3 {
			name = randomLabel() + "." + temp
			if err = store.SetVhostTempName(ctx, sv.N, name); !errors.Is(err, state.ErrConflict) {
				break
			}
		}
	} else {
		err = store.SetVhostTempName(ctx, sv.N, "")
	}
	if err != nil {
		return err
	}
	restore := func() {
		if rerr := store.SetVhostTempName(ctx, sv.N, sv.TempName); rerr != nil {
			h.logger().Error("restoring the temporary name failed", "vhost", sv.ID, "err", rerr)
		}
	}
	changed := sv
	changed.TempName = name
	v, err := renderedVhost(ctx, store, changed)
	if err != nil {
		restore()
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
	if err != nil {
		restore()
		return err
	}
	if err := applyFront(ctx, h, &rollback{h: h}, v, opts); err != nil {
		restore()
		return err
	}
	return nil
}

// randomLabel returns a DNS label of lowercase base32 characters, a to z and 2 to 7, that
// starts with a letter.
func randomLabel() string {
	b := []byte(strings.ToLower(rand.Text())[:tempLabelLen])
	if b[0] < 'a' {
		b[0] = 'a' + b[0] - '2'
	}
	return string(b)
}
