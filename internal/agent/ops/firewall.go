package ops

import (
	"context"
	"errors"

	"github.com/mbevc1/paddock/internal/render"
)

const (
	nft     = "/usr/sbin/nft"
	nftUnit = "paddock-nft.service"
)

// reconcileFirewall writes Paddock's firewall rules and loads them when they changed. Rules
// that fail nft's check or fail to load are put back as they were.
func reconcileFirewall(ctx context.Context, h *Host, res *ReconcileResult) error {
	change, err := h.Files.Write(render.NFTables())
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
