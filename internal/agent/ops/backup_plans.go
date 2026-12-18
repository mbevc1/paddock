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

// maxBackupKeep bounds how many backups a plan keeps of each vhost.
const maxBackupKeep = 366

// BackupPlanInterval is how often the agent looks for due backup plans.
const BackupPlanInterval = time.Minute

// BackupPlanArgs describe a plan for backup.plan.add and backup.plan.edit (§17.3). With no
// owners and no vhosts it covers every vhost; owners and vhosts do not mix. Server adds the
// server backup; a plan of neither files nor databases backs up only the server.
type BackupPlanArgs struct {
	Name      string   `json:"name"`
	Schedule  string   `json:"schedule"`
	Keep      int      `json:"keep"`
	Owners    []string `json:"owners,omitempty"`
	Vhosts    []string `json:"vhosts,omitempty"`
	Files     bool     `json:"files"`
	Databases bool     `json:"databases"`
	Server    bool     `json:"server"`
	Enabled   bool     `json:"enabled"`
}

// BackupPlanView is a plan with the due time it last ran for and, when enabled, the next.
type BackupPlanView struct {
	BackupPlanArgs
	LastDue time.Time `json:"last_due"`
	Next    time.Time `json:"next,omitzero"`
}

// BackupPlanNameArgs name a plan for backup.plan.remove and backup.plan.run.
type BackupPlanNameArgs struct {
	Name string `json:"name"`
}

// BackupPlanSetArgs turn a plan on or off for backup.plan.set.
type BackupPlanSetArgs struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// BackupPlanRun is what one run of a plan did for each vhost it covers.
type BackupPlanRun struct {
	Plan    string          `json:"plan"`
	Backups []BackupView    `json:"backups,omitempty"`
	Failed  []BackupFailure `json:"failed,omitempty"`
}

// BackupFailure is a vhost a plan run could not back up, and why.
type BackupFailure struct {
	VhostID string `json:"vhost_id"`
	Error   string `json:"error"`
}

// registerBackupPlans adds the plan operations for admins and root (§17.8).
func registerBackupPlans(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "backup.plans", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return listPlans(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "backup.plan.add", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupPlanArgs](c)
		if err != nil {
			return nil, err
		}
		p, err := planFromArgs(ctx, store, args)
		if err != nil {
			return nil, err
		}
		// A new plan first runs at its next due time, not for one already past.
		p.QueuedAt = h.now()
		if _, err := store.CreateBackupPlan(ctx, p); err != nil {
			return nil, planErr(err)
		}
		return nil, nil
	}})
	r.Register(agent.Op{Name: "backup.plan.edit", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupPlanArgs](c)
		if err != nil {
			return nil, err
		}
		old, err := planByName(ctx, store, args.Name)
		if err != nil {
			return nil, err
		}
		p, err := planFromArgs(ctx, store, args)
		if err != nil {
			return nil, err
		}
		p.ID, p.QueuedAt = old.ID, h.now()
		return nil, planErr(store.UpdateBackupPlan(ctx, p))
	}})
	r.Register(agent.Op{Name: "backup.plan.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupPlanSetArgs](c)
		if err != nil {
			return nil, err
		}
		p, err := planByName(ctx, store, args.Name)
		if err != nil {
			return nil, err
		}
		p.Enabled, p.QueuedAt = args.Enabled, h.now()
		return nil, planErr(store.UpdateBackupPlan(ctx, p))
	}})
	r.Register(agent.Op{Name: "backup.plan.remove", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupPlanNameArgs](c)
		if err != nil {
			return nil, err
		}
		p, err := planByName(ctx, store, args.Name)
		if err != nil {
			return nil, err
		}
		return nil, store.DeleteBackupPlan(ctx, p.ID)
	}})
	r.Register(agent.Op{Name: "backup.plan.run", Class: agent.ClassAdmin, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupPlanNameArgs](c)
		if err != nil {
			return nil, err
		}
		p, err := planByName(ctx, store, args.Name)
		if err != nil {
			return nil, err
		}
		return RunBackupPlan(ctx, store, h, p)
	}})
}

func planErr(err error) error {
	if errors.Is(err, state.ErrConflict) {
		return api.Errorf(api.CodeConflict, "%v", err)
	}
	return err
}

func planByName(ctx context.Context, store *state.Store, name string) (state.BackupPlan, error) {
	if err := validate.BackupPlanName(name); err != nil {
		return state.BackupPlan{}, invalidArg(err)
	}
	p, err := store.BackupPlanByName(ctx, name)
	if errors.Is(err, state.ErrNotFound) {
		return state.BackupPlan{}, api.Errorf(api.CodeNotFound, "backup plan %s not found", name)
	}
	return p, err
}

// planFromArgs checks a plan's fields and resolves its owners and vhosts.
func planFromArgs(ctx context.Context, store *state.Store, a BackupPlanArgs) (state.BackupPlan, error) {
	if err := validate.BackupPlanName(a.Name); err != nil {
		return state.BackupPlan{}, invalidArg(err)
	}
	sched, err := validate.ParseCronSchedule(a.Schedule)
	if err != nil {
		return state.BackupPlan{}, invalidArg(err)
	}
	switch {
	case a.Keep < 1 || a.Keep > maxBackupKeep:
		return state.BackupPlan{}, api.Errorf(api.CodeInvalidArgument, "a plan keeps 1 to %d backups", maxBackupKeep)
	case !a.Files && !a.Databases && !a.Server:
		return state.BackupPlan{}, api.Errorf(api.CodeInvalidArgument, "a plan backs up files, databases, the server, or a mix")
	case !a.Files && !a.Databases && len(a.Owners)+len(a.Vhosts) > 0:
		return state.BackupPlan{}, api.Errorf(api.CodeInvalidArgument, "a plan of neither files nor databases backs up no vhosts")
	case len(a.Owners) > 0 && len(a.Vhosts) > 0:
		return state.BackupPlan{}, api.Errorf(api.CodeInvalidArgument, "a plan covers owners or vhosts, not both")
	}
	p := state.BackupPlan{Name: a.Name, Scope: state.ScopeAll, Schedule: sched.String(), Keep: a.Keep, Files: a.Files,
		Databases: a.Databases, Server: a.Server, Enabled: a.Enabled}
	if len(a.Owners) > 0 {
		owners, err := store.ListOwners(ctx)
		if err != nil {
			return state.BackupPlan{}, err
		}
		p.Scope = state.ScopeOwners
		for _, name := range a.Owners {
			i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.Name == name })
			if i < 0 {
				return state.BackupPlan{}, api.Errorf(api.CodeNotFound, "owner %q not found", name)
			}
			p.Targets = append(p.Targets, owners[i].ID)
		}
	}
	if len(a.Vhosts) > 0 {
		p.Scope = state.ScopeVhosts
		for _, id := range a.Vhosts {
			n, err := validate.VhostID(id)
			if err != nil {
				return state.BackupPlan{}, invalidArg(err)
			}
			sv, err := store.GetVhost(ctx, n)
			if errors.Is(err, state.ErrNotFound) {
				return state.BackupPlan{}, api.Errorf(api.CodeNotFound, "vhost %s not found", id)
			} else if err != nil {
				return state.BackupPlan{}, err
			}
			if err := requireFiles(sv); err != nil {
				return state.BackupPlan{}, err
			}
			p.Targets = append(p.Targets, int64(n))
		}
	}
	return p, nil
}

func listPlans(ctx context.Context, store *state.Store, h *Host) ([]BackupPlanView, error) {
	plans, err := store.ListBackupPlans(ctx)
	if err != nil {
		return nil, err
	}
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]BackupPlanView, 0, len(plans))
	for _, p := range plans {
		v := BackupPlanView{BackupPlanArgs: BackupPlanArgs{Name: p.Name, Schedule: p.Schedule, Keep: p.Keep, Files: p.Files,
			Databases: p.Databases, Server: p.Server, Enabled: p.Enabled}, LastDue: p.QueuedAt}
		if sched, err := validate.ParseCronSchedule(p.Schedule); err == nil && p.Enabled {
			v.Next = sched.Next(h.now().In(h.zone()))
		}
		for _, t := range p.Targets {
			switch p.Scope {
			case state.ScopeOwners:
				name := fmt.Sprintf("owner %d", t)
				if i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.ID == t }); i >= 0 {
					name = owners[i].Name
				}
				v.Owners = append(v.Owners, name)
			case state.ScopeVhosts:
				id, _ := validate.VhostNumber(int(t))
				v.Vhosts = append(v.Vhosts, id)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// RunBackupPlan backs up each vhost plan p covers, one after another, then each library it
// covers, then the server when the plan includes it. A failure does not stop the rest; each
// backup records why it failed.
func RunBackupPlan(ctx context.Context, store *state.Store, h *Host, p state.BackupPlan) (BackupPlanRun, error) {
	vhosts, err := store.PlanVhosts(ctx, p)
	if err != nil {
		return BackupPlanRun{}, err
	}
	run := BackupPlanRun{Plan: p.Name}
	for _, sv := range vhosts {
		if ctx.Err() != nil {
			return run, ctx.Err()
		}
		v, err := BackupVhost(ctx, store, h, sv.ID, p.ID, p.Keep, BackupContents{Files: p.Files, Databases: p.Databases})
		if err != nil {
			run.Failed = append(run.Failed, BackupFailure{VhostID: sv.ID, Error: backupReason(err)})
			continue
		}
		run.Backups = append(run.Backups, v)
	}
	libs, err := store.PlanLibraries(ctx, p)
	if err != nil {
		return run, err
	}
	for _, owner := range libs {
		if ctx.Err() != nil {
			return run, ctx.Err()
		}
		v, err := BackupLibrary(ctx, store, h, owner, p.ID, p.Keep)
		if err != nil {
			name, _ := libraryItemName(owner)
			run.Failed = append(run.Failed, BackupFailure{VhostID: name, Error: backupReason(err)})
			continue
		}
		run.Backups = append(run.Backups, v)
	}
	if p.Server && ctx.Err() == nil {
		v, err := BackupServer(ctx, store, h, p.ID, p.Keep)
		if err != nil {
			run.Failed = append(run.Failed, BackupFailure{VhostID: ServerBackupDir, Error: backupReason(err)})
		} else {
			run.Backups = append(run.Backups, v)
		}
	}
	return run, nil
}

func (h *Host) zone() *time.Location {
	if h.Zone == nil {
		return time.Local
	}
	return h.Zone
}

// RunDuePlans runs each enabled plan whose schedule fell due since it last ran, at most once
// however many due times passed. The due time is recorded before the run, so a crash midway
// does not repeat it.
func RunDuePlans(ctx context.Context, store *state.Store, h *Host, log *slog.Logger) error {
	plans, err := store.ListBackupPlans(ctx)
	if err != nil {
		return err
	}
	now := h.now().In(h.zone())
	for _, p := range plans {
		if !p.Enabled {
			continue
		}
		sched, err := validate.ParseCronSchedule(p.Schedule)
		if err != nil {
			log.Error("backup plan has a bad schedule", "plan", p.Name, "err", err)
			continue
		}
		due := sched.Last(now)
		if !p.QueuedAt.Before(due) {
			continue
		}
		if err := store.SetBackupPlanQueued(ctx, p.ID, due); err != nil {
			return err
		}
		run, err := RunBackupPlan(ctx, store, h, p)
		if err != nil {
			return err
		}
		log.Info("backup plan ran", "plan", p.Name, "backed_up", len(run.Backups), "failed", len(run.Failed))
	}
	return nil
}

// BackupPlanLoop runs RunDuePlans every interval until ctx ends. Plans run one after another in
// this goroutine, so backups never overlap; a check that comes due while one runs waits for it.
func BackupPlanLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := RunDuePlans(ctx, store, h, log); err != nil && ctx.Err() == nil {
			log.Error("running backup plans failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
