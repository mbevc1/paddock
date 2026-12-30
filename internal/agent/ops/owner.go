package ops

import (
	"context"
	"errors"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// Upper bounds that keep limits within what the host can express.
const (
	maxCount       = 65535
	maxDiskMB      = 1 << 30
	maxMemoryMB    = 1 << 22
	maxCPUQuotaPct = 100 * 1024
	maxTasks       = 1 << 22
)

// LimitsArgs carries limit changes; omitted fields keep their current (or default) value.
type LimitsArgs struct {
	MaxVhosts          *int      `json:"max_vhosts,omitempty"`
	DiskMB             *int      `json:"disk_mb,omitempty"`
	MaxDatabases       *int      `json:"max_databases,omitempty"`
	MaxDBUsers         *int      `json:"max_db_users,omitempty"`
	MaxAccessAccounts  *int      `json:"max_access_accounts,omitempty"`
	PHPVersions        *[]string `json:"php_versions,omitempty"`
	MemoryMaxMB        *int      `json:"memory_max_mb,omitempty"`
	CPUQuotaPct        *int      `json:"cpu_quota_pct,omitempty"`
	TasksMax           *int      `json:"tasks_max,omitempty"`
	PMMaxChildren      *int      `json:"pm_max_children,omitempty"`
	MaxUserConnections *int      `json:"max_user_connections,omitempty"`
	MaxCronJobs        *int      `json:"max_cron_jobs,omitempty"`
	MaxMailPerHour     *int      `json:"max_mail_per_hour,omitempty"`
	MaxMailPerDay      *int      `json:"max_mail_per_day,omitempty"`
	MaxCollaborators   *int      `json:"max_collaborators,omitempty"`
}

// OwnerCreateArgs are the arguments of owner.create.
type OwnerCreateArgs struct {
	Name   string     `json:"name"`
	Limits LimitsArgs `json:"limits"`
}

// OwnerUpdateArgs are the arguments of owner.update.
type OwnerUpdateArgs struct {
	OwnerID int64  `json:"owner_id"`
	Name    string `json:"name"`
}

// OwnerIDArgs identify one owner.
type OwnerIDArgs struct {
	OwnerID int64 `json:"owner_id"`
}

// OwnerUserArgs name the owner user a panel-only change is about. Owner users live in web.db,
// so the agent records the panel's word for them.
type OwnerUserArgs struct {
	OwnerID  int64  `json:"owner_id"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
}

// SessionEndArgs name the user whose panel session an admin ends: an owner's user, or an admin.
type SessionEndArgs struct {
	Role     string `json:"role"`
	OwnerID  int64  `json:"owner_id,omitempty"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
}

// OwnerUserRenameArgs are the arguments of owner.user.rename.
type OwnerUserRenameArgs struct {
	OwnerUserArgs
	NewUsername string `json:"new_username"`
}

// OwnerUserPasswordArgs are the arguments of owner.user.password.reset; never the password.
type OwnerUserPasswordArgs struct {
	OwnerUserArgs
	// Generated is whether the panel made the password up rather than the admin.
	Generated bool `json:"generated"`
	// MustChange is whether the user must choose a new password at their next sign-in.
	MustChange bool `json:"must_change"`
}

// OwnerUserCreateArgs are the arguments of owner.user.create; never the password. The user
// has no ID until the panel adds them.
type OwnerUserCreateArgs struct {
	OwnerID  int64  `json:"owner_id"`
	Username string `json:"username"`
	// Generated is whether the panel made the password up rather than the admin.
	Generated bool `json:"generated"`
	// MustChange is whether the user must choose a new password at their first sign-in.
	MustChange bool `json:"must_change"`
	// Invited is whether the user chooses their password through an invitation link.
	Invited bool `json:"invited,omitempty"`
}

// OwnerMFARequireArgs are the arguments of owner.mfa.require.
type OwnerMFARequireArgs struct {
	OwnerID  int64 `json:"owner_id"`
	Required bool  `json:"required"`
}

// OwnerLimitsArgs are the arguments of owner.limits.set.
type OwnerLimitsArgs struct {
	OwnerID int64      `json:"owner_id"`
	Limits  LimitsArgs `json:"limits"`
}

// OwnerCreated is owner.create's result.
type OwnerCreated struct {
	OwnerID int64 `json:"owner_id"`
}

type bound struct {
	name     string
	src      *int
	dst      *int
	min, max int
}

// apply merges a onto base and validates the result.
func (a LimitsArgs) apply(base state.Limits) (state.Limits, error) {
	out := base
	for _, b := range []bound{
		{"max_vhosts", a.MaxVhosts, &out.MaxVhosts, 0, maxCount},
		{"disk_mb", a.DiskMB, &out.DiskMB, 0, maxDiskMB},
		{"max_databases", a.MaxDatabases, &out.MaxDatabases, 0, maxCount},
		{"max_db_users", a.MaxDBUsers, &out.MaxDBUsers, 0, maxCount},
		{"max_access_accounts", a.MaxAccessAccounts, &out.MaxAccessAccounts, 0, maxCount},
		{"max_cron_jobs", a.MaxCronJobs, &out.MaxCronJobs, 0, maxCount},
		{"max_mail_per_hour", a.MaxMailPerHour, &out.MaxMailPerHour, 0, maxCount},
		{"max_mail_per_day", a.MaxMailPerDay, &out.MaxMailPerDay, 0, maxCount},
		{"max_collaborators", a.MaxCollaborators, &out.MaxCollaborators, 0, maxCount},
		{"memory_max_mb", a.MemoryMaxMB, &out.MemoryMaxMB, 1, maxMemoryMB},
		{"cpu_quota_pct", a.CPUQuotaPct, &out.CPUQuotaPct, 1, maxCPUQuotaPct},
		{"tasks_max", a.TasksMax, &out.TasksMax, 1, maxTasks},
		{"pm_max_children", a.PMMaxChildren, &out.PMMaxChildren, 1, maxCount},
		{"max_user_connections", a.MaxUserConnections, &out.MaxUserConnections, 1, maxCount},
	} {
		if b.src == nil {
			continue
		}
		if *b.src < b.min || *b.src > b.max {
			return state.Limits{}, api.Errorf(api.CodeInvalidArgument, "%s must be between %d and %d", b.name, b.min, b.max)
		}
		*b.dst = *b.src
	}
	if a.PHPVersions != nil {
		seen := map[string]bool{}
		for _, v := range *a.PHPVersions {
			if err := validate.PHPVersion(v); err != nil || seen[v] {
				return state.Limits{}, api.Errorf(api.CodeInvalidArgument, "php_versions must list distinct versions from %s", validate.PHPVersionList())
			}
			seen[v] = true
		}
		out.PHPVersions = append([]string(nil), *a.PHPVersions...)
	}
	return out, nil
}

func checkOwnerID(id int64) error {
	if err := validate.OwnerID(id); err != nil {
		return api.Errorf(api.CodeInvalidArgument, "owner_id must be positive")
	}
	return nil
}

// collaboratorRoom fails with *state.LimitError when the owner has all the collaborators its
// limit allows.
func collaboratorRoom(ctx context.Context, store *state.Store, ownerID int64) error {
	limits, err := store.GetLimits(ctx, ownerID)
	if err != nil {
		return err
	}
	n, err := store.CountCollaborators(ctx, ownerID)
	if err != nil {
		return err
	}
	if n >= limits.MaxCollaborators {
		return &state.LimitError{Resource: state.ResourceCollaborators, Limit: limits.MaxCollaborators}
	}
	return nil
}

func checkOwnerUser(ctx context.Context, store *state.Store, a OwnerUserArgs) error {
	if err := checkOwnerID(a.OwnerID); err != nil {
		return err
	}
	if a.UserID <= 0 {
		return api.Errorf(api.CodeInvalidArgument, "user_id must be positive")
	}
	if err := validate.Username(a.Username); err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	_, err := store.GetOwner(ctx, a.OwnerID)
	return err
}

func checkSessionUser(ctx context.Context, store *state.Store, a SessionEndArgs) error {
	switch a.Role {
	case string(api.RoleOwner):
		return checkOwnerUser(ctx, store, OwnerUserArgs{OwnerID: a.OwnerID, UserID: a.UserID, Username: a.Username})
	case string(api.RoleAdmin):
		if a.OwnerID != 0 {
			return api.Errorf(api.CodeInvalidArgument, "an admin has no owner")
		}
		ad, err := store.GetAdmin(ctx, a.UserID)
		if err != nil {
			return err
		}
		if ad.Username != a.Username {
			return api.Errorf(api.CodeNotFound, "no admin %d named %q", a.UserID, a.Username)
		}
		return nil
	}
	return api.Errorf(api.CodeInvalidArgument, "role must be owner or admin")
}

func displayName(name string) error {
	if err := validate.DisplayName(name); err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	return nil
}

// RegisterOwners adds owner.defaults.get and owner.defaults.set, owner.create, owner.update, owner.delete, owner.disable, owner.enable,
// owner.limits.set, and the owner account ops.
//
// A limit change reaches the owner's running vhosts at once: see applyOwnerLimits.
func RegisterOwners(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.defaults.get", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		l, err := store.DefaultOwnerLimits(ctx)
		if err != nil {
			return nil, err
		}
		return limitsView(l), nil
	}})
	// Only owners created afterwards get changed defaults; existing owners keep their limits.
	r.Register(agent.Op{Name: "owner.defaults.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LimitsArgs](c)
		if err != nil {
			return nil, err
		}
		current, err := store.DefaultOwnerLimits(ctx)
		if err != nil {
			return nil, err
		}
		l, err := args.apply(current)
		if err != nil {
			return nil, err
		}
		if err := store.SetDefaultOwnerLimits(ctx, l); err != nil {
			return nil, err
		}
		return limitsView(l), nil
	}})
	r.Register(agent.Op{Name: "owner.create", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerCreateArgs](c)
		if err != nil {
			return nil, err
		}
		if err := displayName(args.Name); err != nil {
			return nil, err
		}
		defaults, err := store.DefaultOwnerLimits(ctx)
		if err != nil {
			return nil, err
		}
		limits, err := args.Limits.apply(defaults)
		if err != nil {
			return nil, err
		}
		o, err := store.CreateOwner(ctx, args.Name, limits)
		if errors.Is(err, state.ErrConflict) {
			return nil, api.Errorf(api.CodeConflict, "owner %q exists", args.Name)
		}
		if err != nil {
			return nil, err
		}
		return OwnerCreated{OwnerID: o.ID}, nil
	}})

	r.Register(agent.Op{Name: "owner.update", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUpdateArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		if err := displayName(args.Name); err != nil {
			return nil, err
		}
		return nil, store.RenameOwner(ctx, args.OwnerID, args.Name)
	}})

	// These change nothing here: they hold the panel's changes to owner users in web.db to the
	// admin gate and put them in the audit log.
	r.Register(agent.Op{Name: "owner.user.mfa.reset", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUserArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, checkOwnerUser(ctx, store, args)
	}})
	r.Register(agent.Op{Name: "session.end", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[SessionEndArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, checkSessionUser(ctx, store, args)
	}})
	r.Register(agent.Op{Name: "owner.user.rename", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUserRenameArgs](c)
		if err != nil {
			return nil, err
		}
		if err := validate.Username(args.NewUsername); err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "%v", err)
		}
		if args.NewUsername == args.Username {
			return nil, api.Errorf(api.CodeInvalidArgument, "the new username is the current one")
		}
		return nil, checkOwnerUser(ctx, store, args.OwnerUserArgs)
	}})
	r.Register(agent.Op{Name: "owner.user.password.reset", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUserPasswordArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, checkOwnerUser(ctx, store, args.OwnerUserArgs)
	}})
	for _, name := range []string{"owner.user.remove", "owner.user.disable", "owner.user.enable", "owner.user.primary", "owner.user.invite"} {
		r.Register(agent.Op{Name: name, Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[OwnerUserArgs](c)
			if err != nil {
				return nil, err
			}
			return nil, checkOwnerUser(ctx, store, args)
		}})
	}
	r.Register(agent.Op{Name: "owner.user.create", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerUserCreateArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		if err := validate.Username(args.Username); err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "%v", err)
		}
		if _, err := store.GetOwner(ctx, args.OwnerID); err != nil {
			return nil, err
		}
		return nil, collaboratorRoom(ctx, store, args.OwnerID)
	}})
	r.Register(agent.Op{Name: "owner.mfa.require", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerMFARequireArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		_, err = store.GetOwner(ctx, args.OwnerID)
		return nil, err
	}})

	r.Register(agent.Op{Name: "owner.delete", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerIDArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		if _, err := store.GetOwnerAccount(ctx, args.OwnerID); err == nil {
			return nil, api.Errorf(api.CodeConflict, "owner %d still has an SFTP account; remove it with paddock owner-account remove", args.OwnerID)
		} else if !errors.Is(err, state.ErrNotFound) {
			return nil, err
		}
		if has, err := store.HasOwnerLibrary(ctx, args.OwnerID); err != nil {
			return nil, err
		} else if has {
			return nil, api.Errorf(api.CodeConflict, "owner %d still has a library; remove it on their SFTP page", args.OwnerID)
		}
		err = store.DeleteOwner(ctx, args.OwnerID)
		if errors.Is(err, state.ErrConflict) {
			return nil, api.Errorf(api.CodeConflict, "owner %d still has vhosts", args.OwnerID)
		}
		return nil, err
	}})

	for name, disabled := range map[string]bool{"owner.disable": true, "owner.enable": false} {
		r.Register(agent.Op{Name: name, Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[OwnerIDArgs](c)
			if err != nil {
				return nil, err
			}
			return nil, setOwnerDisabled(ctx, store, h, args.OwnerID, disabled)
		}})
	}

	registerOwnerAccounts(r, store, h)
	registerOwnerLibraries(r, store, h)
	registerOwnerUsers(r, store, h)

	r.Register(agent.Op{Name: "owner.limits.set", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerLimitsArgs](c)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerID(args.OwnerID); err != nil {
			return nil, err
		}
		current, err := store.GetLimits(ctx, args.OwnerID)
		if err != nil {
			return nil, err
		}
		limits, err := args.Limits.apply(current)
		if err != nil {
			return nil, err
		}
		if err := store.SetLimits(ctx, args.OwnerID, limits); err != nil {
			return nil, err
		}
		return nil, applyOwnerLimits(ctx, store, h, args.OwnerID, current, limits)
	}})
}

// hostLimitsChanged reports whether limits enforced on the host, rather than only checked
// against state.db, differ.
func hostLimitsChanged(a, b state.Limits) bool {
	return a.MemoryMaxMB != b.MemoryMaxMB || a.CPUQuotaPct != b.CPUQuotaPct || a.TasksMax != b.TasksMax ||
		a.PMMaxChildren != b.PMMaxChildren || a.MaxUserConnections != b.MaxUserConnections || a.DiskMB != b.DiskMB
}

// applyOwnerLimits brings the owner's vhosts to limits just saved by reconciling them: owner
// slice, FPM pools, DB connection limits, and XFS limits. A new disk limit re-measures the
// owner first, so crossing it freezes or releases the vhosts now rather than at the next
// usage scan. The limits stay saved on failure, and the next reconcile retries.
func applyOwnerLimits(ctx context.Context, store *state.Store, h *Host, ownerID int64, old, limits state.Limits) error {
	if !hostLimitsChanged(old, limits) {
		return nil
	}
	left := func(what string) error {
		return api.Errorf(api.CodeApplyFailed, "limits saved, but %s; a reconcile retries it", what)
	}
	diskChanged := old.DiskMB != limits.DiskMB
	var m measurement
	if diskChanged {
		var err error
		if m, err = measure(ctx, h); err != nil {
			h.logger().Error("measuring disk use failed", "err", err)
			return left("measuring disk use failed")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if diskChanged {
		if err := enforceOwner(ctx, store, h, ownerID, m); err != nil {
			h.logger().Error("checking the new disk limit failed", "owner", ownerID, "err", err)
			return left("checking disk use against the new limit failed")
		}
	}
	res, err := reconcileOwner(ctx, store, h, ownerID)
	if err != nil {
		return err
	}
	if len(res.Errors) > 0 {
		return left("applying them left " + problems(len(res.Errors)) + ": " + strings.Join(res.Errors, "; "))
	}
	return nil
}
