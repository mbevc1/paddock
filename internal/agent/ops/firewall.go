package ops

import (
	"context"
	"errors"
	"slices"

	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	nft     = "/usr/sbin/nft"
	nftUnit = "paddock-nft.service"
)

// reconcileFirewall writes Paddock's firewall rules and loads them when they changed. Rules
// that fail nft's check or fail to load are put back as they were. The caller holds h.mu.
func reconcileFirewall(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	noMail, err := store.DirectMailBlockedVhosts(ctx)
	if err != nil {
		return err
	}
	apps, err := store.AppPorts(ctx)
	if err != nil {
		return err
	}
	// The server-wide mail port setting is an SELinux boolean for sites' PHP, which apps run
	// without, so the firewall holds apps to it.
	mailPorts, err := store.SitesMailPorts(ctx)
	if err != nil {
		return err
	}
	ports := make([]int, len(apps))
	for i, a := range apps {
		ports[i] = a.Port
		if !mailPorts && !slices.Contains(noMail, a.N) {
			noMail = append(noMail, a.N)
		}
	}
	slices.Sort(noMail)
	change, err := h.Files.Write(render.NFTables(noMail, ports))
	if err != nil || !change.Changed() {
		return err
	}
	if err := h.run(ctx, nft, "-c", "-f", render.NFTablesPath); err != nil {
		return restoreConfig(h, change, "checking the firewall rules", err)
	}
	if err := h.run(ctx, systemctl, "reload-or-restart", nftUnit); err != nil {
		err = restoreConfig(h, change, "loading the firewall rules", err)
		if rerr := h.run(ctx, systemctl, "reload-or-restart", nftUnit); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	res.Changed = append(res.Changed, render.NFTablesPath)
	return nil
}
