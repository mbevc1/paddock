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
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// Site log rotation: each log is rotated once a day, or sooner at the size an admin set, its
// copy is compressed once nothing has written to it for logSettle, and kept for the days an
// admin set.
const (
	LogRotateInterval = 10 * time.Minute
	logSettle         = 5 * time.Minute
)

// LogRotationView is how the agent rotates site logs; logrotation.set takes the same fields.
type LogRotationView struct {
	KeepDays int `json:"keep_days"`
	RotateMB int `json:"rotate_mb"`
}

func registerLogRotation(r *agent.Registry, store *state.Store) {
	r.Register(agent.Op{Name: "logrotation.get", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		lr, err := store.LogRotation(ctx)
		return LogRotationView{KeepDays: lr.KeepDays, RotateMB: lr.RotateMB}, err
	}})
	r.Register(agent.Op{Name: "logrotation.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LogRotationView](c)
		if err != nil {
			return nil, err
		}
		if err := validate.LogRotation(args.KeepDays, args.RotateMB); err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "%v", err)
		}
		return nil, store.SetLogRotation(ctx, state.LogRotation{KeepDays: args.KeepDays, RotateMB: args.RotateMB})
	}})
}

// siteLogs are the logs the backend Apache, PHP-FPM and PHP write in a vhost's logs folder.
var siteLogs = func() []string {
	out := make([]string, 0, len(logFiles))
	for _, f := range logFiles {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}()

// RotateSiteLogs rotates the logs of every site that has them, then has the site's running
// Apache and PHP-FPM reopen theirs; PHP opens its error log for each message. Compressing and
// deleting old copies runs after, outside the agent's lock.
func RotateSiteLogs(ctx context.Context, store *state.Store, h *Host) error {
	lr, err := store.LogRotation(ctx)
	if err != nil {
		return err
	}
	keep, rotateBytes := time.Duration(lr.KeepDays)*24*time.Hour, int64(lr.RotateMB)<<20
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return err
	}
	var errs []error
	for _, sv := range vhosts {
		if sv.IsRedirect() || (sv.Status != state.VhostActive && sv.Status != state.VhostSuspended) {
			continue
		}
		if err := rotateSite(ctx, store, h, sv, rotateBytes); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sv.ID, err))
		}
		if err := h.FS.TidyLogs(BaseWWW, sv.ID, sv.UID, h.now(), siteLogs, logSettle, keep); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sv.ID, err))
		}
	}
	return errors.Join(errs...)
}

func rotateSite(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, rotateBytes int64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	rotated, err := h.FS.RotateLogs(BaseWWW, sv.ID, sv.UID, h.now(), siteLogs, rotateBytes)
	if len(rotated) == 0 {
		return err
	}
	v, verr := renderedVhost(ctx, store, sv)
	if verr != nil {
		return errors.Join(err, verr)
	}
	if h.unitState(ctx, v.HTTPDUnit()) == UnitActive {
		if rerr := h.run(ctx, systemctl, "reload", v.HTTPDUnit()); rerr != nil {
			err = errors.Join(err, h.applyFailed("reopening the logs of "+v.HTTPDUnit(), rerr))
		}
	}
	if h.unitState(ctx, v.FPMUnit()) == UnitActive {
		if rerr := h.run(ctx, systemctl, "kill", "--kill-who=main", "--signal=SIGUSR1", v.FPMUnit()); rerr != nil {
			err = errors.Join(err, h.applyFailed("reopening the log of "+v.FPMUnit(), rerr))
		}
	}
	return err
}

// LogRotateLoop rotates site logs every interval until ctx ends.
func LogRotateLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := RotateSiteLogs(ctx, store, h); err != nil && ctx.Err() == nil {
			log.Warn("rotating site logs failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
