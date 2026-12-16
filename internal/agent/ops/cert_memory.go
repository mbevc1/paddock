package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/state"
)

// certDomains reads md-status and keeps the failures mod_md has forgotten. On every start or
// graceful restart of the front Apache, mod_md purges the renewal job of a domain whose last
// run failed, with its error count and last result, so md-status shows nothing wrong until the
// next attempt fails again. The agent remembers a failure in state.db until mod_md has a
// renewed certificate waiting or serves one that outlives the certificate the domain had then.
func certDomains(ctx context.Context, store *state.Store, h *Host) ([]MDDomain, error) {
	domains, err := h.mdStatus(ctx)
	if err != nil {
		return nil, err
	}
	return domains, rememberCertFailures(ctx, store, domains)
}

func rememberCertFailures(ctx context.Context, store *state.Store, domains []MDDomain) error {
	known, err := store.CertFailures(ctx)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(domains))
	for i := range domains {
		d := &domains[i]
		seen[d.Name] = true
		rec, has := known[d.Name]
		switch {
		case d.Error != "" && (d.LastFailed || !has):
			if !has || rec.Error != d.Error || !rec.NotAfter.Equal(d.NotAfter) {
				if err := store.SetCertFailure(ctx, state.CertFailure{Name: d.Name, Error: d.Error, NotAfter: d.NotAfter}); err != nil {
					return err
				}
			}
		case !has:
		case d.Staged || d.NotAfter.After(rec.NotAfter):
			if err := store.DeleteCertFailure(ctx, d.Name); err != nil {
				return err
			}
		default:
			d.Error = rec.Error
			d.Errors = max(d.Errors, 1)
		}
	}
	for name := range known {
		if !seen[name] {
			if err := store.DeleteCertFailure(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}
