package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// UnitState is a systemd unit's state on the status page.
type UnitState string

// Unit states reported by server.health.
const (
	UnitActive   UnitState = "active"
	UnitInactive UnitState = "inactive"
	UnitUnknown  UnitState = "unknown"
)

// VhostHealth is one vhost's certificate and service state. Backend and FPM are empty for a
// vhost that is not active, whose units are expected to be stopped.
type VhostHealth struct {
	ID         string            `json:"id"`
	OwnerID    int64             `json:"owner_id"`
	Primary    string            `json:"primary"`
	PHPVersion string            `json:"php_version"`
	Status     state.VhostStatus `json:"status"`
	Cert       CertStatus        `json:"cert"`
	Backend    UnitState         `json:"backend,omitempty"`
	FPM        UnitState         `json:"fpm,omitempty"`
	// Redirect marks a redirect vhost, which has no units.
	Redirect bool `json:"redirect,omitempty"`
}

// VhostCert is one vhost's certificate as the vhost lists show it, without mod_md's log.
type VhostCert struct {
	VhostID string     `json:"vhost_id"`
	Cert    CertStatus `json:"cert"`
}

func registerHealth(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "server.health", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return serverHealth(ctx, store, h)
	}})
	// Owners see their own vhosts; admins any owner's, or every owner's with none named.
	r.Register(agent.Op{Name: "cert.summary", Class: agent.ClassOwner, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := args.OwnerID
		if c.Actor.Role == api.RoleOwner {
			owner = c.Actor.OwnerID
		}
		return certSummary(ctx, store, h, owner)
	}})
}

func certSummary(ctx context.Context, store *state.Store, h *Host, owner int64) ([]VhostCert, error) {
	vhosts, err := store.ListVhosts(ctx, owner)
	if err != nil {
		return nil, err
	}
	certs := h.certLookup(ctx)
	out := make([]VhostCert, 0, len(vhosts))
	for _, sv := range vhosts {
		view, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		c, err := certs.status(ctx, store, sv, view.Primary)
		if err != nil {
			return nil, err
		}
		out = append(out, VhostCert{VhostID: sv.ID, Cert: c})
	}
	return out, nil
}

// certLookup holds mod_md's status, read once for the certificates of several vhosts.
type certLookup struct {
	byName map[string]MDDomain
	err    error
}

func (h *Host) certLookup(ctx context.Context) certLookup {
	md, err := h.mdStatus(ctx)
	if err != nil {
		h.logger().Warn("reading md-status failed", "err", err)
	}
	l := certLookup{byName: make(map[string]MDDomain, len(md)), err: err}
	for _, d := range md {
		l.byName[d.Name] = d
	}
	return l
}

// status is the certificate of sv, whose primary domain is primary.
func (l certLookup) status(ctx context.Context, store *state.Store, sv state.Vhost, primary string) (CertStatus, error) {
	c, err := store.GetCert(ctx, sv.N)
	if err != nil {
		return CertStatus{}, err
	}
	out := CertStatus{Source: c.Source}
	if !c.NotAfter.IsZero() {
		out.NotAfter = &c.NotAfter
	}
	if c.Source == state.CertACME {
		if l.err != nil {
			out.Error = "certificate status unavailable"
		} else if d, ok := l.byName[primary]; ok {
			out.State, out.Error = d.State, d.Error
			if !d.NotAfter.IsZero() {
				out.NotAfter = &d.NotAfter
			}
		}
	}
	return out, nil
}

func serverHealth(ctx context.Context, store *state.Store, h *Host) ([]VhostHealth, error) {
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return nil, err
	}
	certs := h.certLookup(ctx)
	out := make([]VhostHealth, 0, len(vhosts))
	for _, sv := range vhosts {
		view, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		vh := VhostHealth{ID: sv.ID, OwnerID: sv.OwnerID, Primary: view.Primary, PHPVersion: sv.PHPVersion, Status: sv.Status,
			Redirect: sv.IsRedirect()}
		if vh.Cert, err = certs.status(ctx, store, sv, view.Primary); err != nil {
			return nil, err
		}
		if sv.Status == state.VhostActive && !sv.IsRedirect() {
			v, err := renderedVhost(ctx, store, sv)
			if err != nil {
				return nil, err
			}
			vh.Backend = h.unitState(ctx, v.HTTPDUnit())
			vh.FPM = h.unitState(ctx, v.FPMUnit())
		}
		out = append(out, vh)
	}
	return out, nil
}

func (h *Host) unitState(ctx context.Context, unit string) UnitState {
	err := h.run(ctx, systemctl, "is-active", "--quiet", unit)
	switch {
	case err == nil:
		return UnitActive
	case exitCode(err) == systemctlNotActive:
		return UnitInactive
	default:
		h.logger().Warn("checking a unit failed", "unit", unit, "err", err)
		return UnitUnknown
	}
}
