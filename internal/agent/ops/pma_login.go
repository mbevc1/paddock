package ops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	// PMALoginTTL is how long a phpMyAdmin sign-in's MariaDB account lasts.
	PMALoginTTL = 2 * time.Hour
	// PMACleanupInterval is how often the agent drops expired sign-in accounts.
	PMACleanupInterval = 5 * time.Minute
	// maxPMALogins caps the unexpired sign-ins of one vhost.
	maxPMALogins = 10
)

// PMAAvailable is pma.available's result: whether owners can open phpMyAdmin, and where.
type PMAAvailable struct {
	Enabled  bool   `json:"enabled"`
	Hostname string `json:"hostname,omitempty"`
}

// PMALogin is a temporary MariaDB account with grants on one vhost's databases.
type PMALogin struct {
	User      string    `json:"user"`
	Password  string    `json:"password"`
	Hostname  string    `json:"hostname"`
	ExpiresAt time.Time `json:"expires_at"`
}

func registerPMALogin(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "pma.available", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		p, err := store.GetPMA(ctx)
		if err != nil || !p.Enabled {
			return PMAAvailable{}, err
		}
		return PMAAvailable{Enabled: true, Hostname: p.Hostname}, nil
	}})
	r.Register(agent.Op{Name: "pma.login", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		return pmaLogin(ctx, store, h, c.Actor, args.VhostID)
	}})
}

// pmaLogin creates a MariaDB account for one phpMyAdmin sign-in: full privileges on the
// vhost's databases only, the owner's connection limit, writes revoked while the owner is over
// their disk limit, and an expiry after which the agent drops it.
func pmaLogin(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (PMALogin, error) {
	sv, err := usableVhost(ctx, store, h, actor, vhostID)
	if err != nil {
		return PMALogin{}, err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive {
		return PMALogin{}, api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	p, err := store.GetPMA(ctx)
	if err != nil {
		return PMALogin{}, err
	}
	if !p.Enabled {
		return PMALogin{}, api.Errorf(api.CodeConflict, "phpMyAdmin is not enabled on this server")
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return PMALogin{}, err
	}
	quota, err := store.GetQuotaState(ctx, sv.OwnerID)
	if err != nil {
		return PMALogin{}, err
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return PMALogin{}, err
	}
	name := "pma_" + hex.EncodeToString(suffix)
	password, err := mariadb.NewPassword()
	if err != nil {
		return PMALogin{}, err
	}
	create, err := mariadb.CreateUser(name, sv.ID, password, mariadb.PrivilegesAll, limits.MaxUserConnections)
	if err != nil {
		return PMALogin{}, err
	}
	now := h.now()
	u := state.PMAUser{Name: name, VhostN: sv.N, ExpiresAt: now.Add(PMALoginTTL)}
	// Recorded first, so the cleanup finds the account even if the agent stops halfway.
	if err := store.AddPMAUser(ctx, u, now, maxPMALogins); err != nil {
		return PMALogin{}, err
	}
	if _, err := h.db().Exec(ctx, create); err != nil {
		h.forgetPMAUser(ctx, store, u)
		return PMALogin{}, h.applyFailed("creating a phpMyAdmin account", err)
	}
	if quota.Enforced {
		revoke, err := mariadb.RevokeWrites(sv.ID, nil, []string{name})
		if err == nil {
			err = h.db().ExecEach(ctx, revoke, mariadb.NoSuchGrant, mariadb.NoSuchTableGrant)
		}
		if err != nil {
			h.forgetPMAUser(ctx, store, u)
			return PMALogin{}, h.applyFailed("limiting a phpMyAdmin account", err)
		}
	}
	return PMALogin{User: name, Password: password, Hostname: p.Hostname, ExpiresAt: u.ExpiresAt}, nil
}

// forgetPMAUser drops a half-created account and its record, logging failures: the caller
// already reports the original error.
func (h *Host) forgetPMAUser(ctx context.Context, store *state.Store, u state.PMAUser) {
	if err := dropPMAUsers(ctx, store, h, []state.PMAUser{u}); err != nil {
		h.logger().Error("dropping a half-created phpMyAdmin account failed", "err", err)
	}
}

// dropPMAUsers drops accounts, ends their connections, and forgets them. It tries every
// account before reporting a failure.
func dropPMAUsers(ctx context.Context, store *state.Store, h *Host, users []state.PMAUser) error {
	var failed error
	for _, u := range users {
		drop, err := mariadb.DropUsers(u.Name)
		if err != nil {
			return err
		}
		kill, err := mariadb.KillUser(u.Name)
		if err != nil {
			return err
		}
		// Dropping first keeps a new connection from slipping in before the kill.
		if err := h.db().ExecEach(ctx, []string{strings.TrimSuffix(drop, ";\n"), kill}, mariadb.NoSuchThread); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if err := store.DeletePMAUser(ctx, u.Name); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// dropExpiredPMAUsers drops the accounts expired by now.
func dropExpiredPMAUsers(ctx context.Context, store *state.Store, h *Host) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	users, err := store.ListPMAUsers(ctx, 0, h.now())
	if err != nil || len(users) == 0 {
		return err
	}
	return dropPMAUsers(ctx, store, h, users)
}

// PMACleanupLoop drops expired phpMyAdmin accounts every interval until ctx ends.
func PMACleanupLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := dropExpiredPMAUsers(ctx, store, h); err != nil && ctx.Err() == nil {
			log.Error("dropping expired phpMyAdmin accounts failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
