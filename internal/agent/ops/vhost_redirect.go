package ops

import (
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// RedirectArgs say where a redirect vhost (§20) sends its visitors.
type RedirectArgs struct {
	URL  string `json:"url"`
	Code int    `json:"code"`
	// KeepPath appends the requested path to URL; otherwise every request goes to URL itself.
	KeepPath bool `json:"keep_path,omitempty"`
}

// RedirectView is a redirect vhost's target as the panel sees it.
type RedirectView RedirectArgs

// VhostRedirectArgs are the arguments of vhost.redirect.set.
type VhostRedirectArgs struct {
	VhostID string `json:"vhost_id"`
	RedirectArgs
}

func registerVhostRedirect(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.redirect.set", Class: agent.ClassOwner, Collab: agent.CollabSite,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[VhostRedirectArgs](c)
			if err != nil {
				return nil, err
			}
			if err := setRedirect(ctx, store, h, c.Actor, args); err != nil {
				return nil, err
			}
			return VhostResult{VhostID: args.VhostID}, nil
		}})
}

// requireSite refuses redirect and app vhosts, which have no public files, PHP or databases.
func requireSite(sv state.Vhost) error {
	if sv.IsApp() {
		return api.Errorf(api.CodeConflict, "vhost %s runs an app and hosts no site", sv.ID)
	}
	if sv.IsRedirect() {
		return api.Errorf(api.CodeConflict, "vhost %s is a redirect and hosts no site", sv.ID)
	}
	return nil
}

// loadSite is loadVhost for operations only a site supports.
func loadSite(ctx context.Context, store *state.Store, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadVhost(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	return sv, requireSite(sv)
}

// loadServed is loadVhost for operations a site and an app support, and a redirect does not.
func loadServed(ctx context.Context, store *state.Store, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadVhost(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	if sv.IsRedirect() {
		return state.Vhost{}, requireSite(sv)
	}
	return sv, nil
}

// requireFiles refuses a redirect vhost whose private space is off, which has no files.
func requireFiles(sv state.Vhost) error {
	if !sv.HasFiles() {
		return api.Errorf(api.CodeConflict, "redirect %s has no private space", sv.ID)
	}
	return nil
}

// loadFiles is loadVhost for operations on a vhost's files alone.
func loadFiles(ctx context.Context, store *state.Store, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadVhost(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	return sv, requireFiles(sv)
}

// checkRedirect validates a redirect and refuses one that points back at its own domains,
// which would loop.
func checkRedirect(args RedirectArgs, domains []string) (state.Redirect, error) {
	if err := validate.RedirectCode(args.Code); err != nil {
		return state.Redirect{}, invalidArg(err)
	}
	target, err := validate.RedirectURL(args.URL, args.KeepPath)
	if err != nil {
		return state.Redirect{}, invalidArg(err)
	}
	u, err := url.Parse(target)
	if err != nil {
		return state.Redirect{}, invalidArg(err)
	}
	if slices.Contains(domains, u.Hostname()) {
		return state.Redirect{}, api.Errorf(api.CodeInvalidArgument, "the redirect URL points at %s, which this vhost serves", u.Hostname())
	}
	return state.Redirect{URL: target, Code: args.Code, KeepPath: args.KeepPath}, nil
}

// createRedirectVhost records a redirect vhost and writes its front config; it has no user,
// files, units, or databases. A failure removes the record again.
func createRedirectVhost(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostCreateArgs) (string, error) {
	if args.PHPVersion != "" || args.Database != "" {
		return "", api.Errorf(api.CodeInvalidArgument, "a redirect vhost has no PHP version or database")
	}
	if err := checkOwnerID(args.OwnerID); err != nil {
		return "", err
	}
	if err := scopeOwner(actor, args.OwnerID); err != nil {
		return "", err
	}
	primary, aliases, err := canonicalDomains(args.PrimaryDomain, args.Aliases)
	if err != nil {
		return "", err
	}
	if err := h.notReserved(ctx, store, primary, aliases); err != nil {
		return "", err
	}
	r, err := checkRedirect(*args.Redirect, append([]string{primary}, aliases...))
	if err != nil {
		return "", err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	sv, err := store.CreateRedirectVhost(ctx, args.OwnerID, r, primary, aliases)
	if errors.Is(err, state.ErrConflict) {
		return "", api.Errorf(api.CodeConflict, "a domain is already in use")
	}
	if err != nil {
		return "", err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return store.DeleteVhost(ctx, sv.N) })
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		undo.run(ctx)
		return "", err
	}
	if err := applyFront(ctx, h, undo, v, render.FrontOptions{TLS: render.TLSACME}); err != nil {
		undo.run(ctx)
		return "", err
	}
	if err := store.SetVhostStatus(ctx, sv.N, state.VhostActive); err != nil {
		undo.run(ctx)
		return "", err
	}
	return sv.ID, nil
}

// setRedirect changes a redirect vhost's target and rewrites its front config.
func setRedirect(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostRedirectArgs) error {
	sv, err := loadVhost(ctx, store, actor, args.VhostID)
	if err != nil {
		return err
	}
	if !sv.IsRedirect() {
		return api.Errorf(api.CodeConflict, "vhost %s is not a redirect", sv.ID)
	}
	sv, err = lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	domains, err := store.Domains(ctx, sv.N)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(domains))
	for _, d := range domains {
		names = append(names, d.Name)
	}
	r, err := checkRedirect(args.RedirectArgs, names)
	if err != nil {
		return err
	}
	next := sv
	next.Redirect = &r
	v, err := renderedVhost(ctx, store, next)
	if err != nil {
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	if err := applyFront(ctx, h, undo, v, opts); err != nil {
		return err
	}
	if err := store.SetVhostRedirect(ctx, sv.N, r); err != nil {
		undo.run(ctx)
		return err
	}
	return nil
}

// setRedirectSuspended makes a redirect vhost's front answer 503, or redirect again, and
// records the change; a redirect vhost has no units to stop.
func setRedirectSuspended(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, by string) error {
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, by != "")
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	if err := applyFront(ctx, h, undo, v, opts); err != nil {
		return err
	}
	if err := store.SetVhostSuspension(ctx, sv.N, by); err != nil {
		undo.run(ctx)
		return err
	}
	return nil
}

// teardownRedirect removes the front config and uploaded certificate of a redirect or app vhost.
func teardownRedirect(ctx context.Context, h *Host, v render.Vhost) error {
	if err := removeFront(ctx, h, v); err != nil {
		return err
	}
	chain, key := render.CertPaths(v)
	for _, f := range []string{chain, key} {
		if _, err := h.Files.Remove(f); err != nil {
			return h.applyFailed("removing "+f, err)
		}
	}
	return nil
}
