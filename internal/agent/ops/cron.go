package ops

import (
	"bufio"
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	journalctl  = "/usr/bin/journalctl"
	unitDir     = "/etc/systemd/system"
	cronLogRows = 50
	// maxLogLine bounds one journal line passed to the panel.
	maxLogLine = 500
)

// CronJobArgs are the arguments of cron.create and, with JobID, cron.update.
type CronJobArgs struct {
	VhostID  string   `json:"vhost_id"`
	JobID    int64    `json:"job_id,omitempty"`
	Schedule string   `json:"schedule"`
	Script   string   `json:"script"`
	Args     []string `json:"args"`
	Enabled  bool     `json:"enabled"`
}

// CronJobRef names one job of a vhost, for cron.delete, cron.run and cron.log.
type CronJobRef struct {
	VhostID string `json:"vhost_id"`
	JobID   int64  `json:"job_id"`
}

// CronJobView is a job as the panel shows it. The run fields are empty when systemd could
// not be asked; LastResult is systemd's, such as "success", "exit-code" or "timeout".
type CronJobView struct {
	ID         int64     `json:"id"`
	Schedule   string    `json:"schedule"`
	Script     string    `json:"script"`
	Args       []string  `json:"args"`
	Enabled    bool      `json:"enabled"`
	Running    bool      `json:"running"`
	LastRun    time.Time `json:"last_run"`
	NextRun    time.Time `json:"next_run"`
	LastResult string    `json:"last_result,omitempty"`
	ExitStatus int       `json:"exit_status"`
}

// CronLogView is the end of a job's journal, and the cursor cron.log.follow picks up at.
type CronLogView struct {
	Lines  []string `json:"lines"`
	Cursor string   `json:"cursor,omitempty"`
}

// CronLogFollowArgs are the arguments of cron.log.follow: the job and the cursor that cron.log or
// the previous follow returned, empty when the journal held nothing for the job.
type CronLogFollowArgs struct {
	CronJobRef
	Cursor string `json:"cursor"`
}

// cronFollowRows bounds the lines one cron.log.follow returns; the rest wait for the next.
const cronFollowRows = 200

// registerCron adds cron.list, cron.create, cron.update, cron.delete, cron.run, and cron.log.
func registerCron(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "cron.list", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return listCron(ctx, store, h, sv)
	}})
	r.Register(agent.Op{Name: "cron.create", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronJobArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, createCron(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "cron.update", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronJobArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, updateCron(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "cron.delete", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronJobRef](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteCron(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "cron.run", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronJobRef](c)
		if err != nil {
			return nil, err
		}
		return nil, runCron(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "cron.log", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronJobRef](c)
		if err != nil {
			return nil, err
		}
		return cronLog(ctx, store, h, c.Actor, args)
	}})
	follow := func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[CronLogFollowArgs](c)
		if err != nil {
			return nil, err
		}
		return followCronLog(ctx, store, h, c.Actor, args)
	}
	// A stream's first read is audited, so every stream leaves one entry; the reads after it are quiet.
	r.Register(agent.Op{Name: "cron.log.follow.start", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: follow})
	r.Register(agent.Op{Name: "cron.log.follow", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Quiet: true, Handler: follow})
}

// cronJob validates a job's fields and returns it with its schedule in canonical form.
func cronJob(n int, args CronJobArgs) (state.CronJob, error) {
	s, err := validate.ParseCronSchedule(args.Schedule)
	if err != nil {
		return state.CronJob{}, invalidArg(err)
	}
	if err := validate.CronScript(args.Script); err != nil {
		return state.CronJob{}, invalidArg(err)
	}
	if err := validate.CronArgs(args.Args); err != nil {
		return state.CronJob{}, invalidArg(err)
	}
	return state.CronJob{ID: args.JobID, VhostN: n, Schedule: s.String(), Script: args.Script,
		Args: slices.Clone(args.Args), Enabled: args.Enabled}, nil
}

// cronVhost loads and locks the vhost, which must be active or suspended; on success the
// caller holds h.mu and must unlock it.
func cronVhost(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (state.Vhost, render.Vhost, []state.CronJob, error) {
	sv, err := usableVhost(ctx, store, h, actor, vhostID)
	if err != nil {
		return state.Vhost{}, render.Vhost{}, nil, err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err == nil {
		var jobs []state.CronJob
		if jobs, err = store.ListCronJobs(ctx, sv.N); err == nil {
			return sv, v, jobs, nil
		}
	}
	h.mu.Unlock()
	return state.Vhost{}, render.Vhost{}, nil, err
}

func findJob(jobs []state.CronJob, id int64) (int, error) {
	i := slices.IndexFunc(jobs, func(j state.CronJob) bool { return j.ID == id })
	if i < 0 {
		return -1, api.Errorf(api.CodeNotFound, "cron job %d not found", id)
	}
	return i, nil
}

func createCron(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronJobArgs) error {
	sv, v, jobs, err := cronVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	job, err := cronJob(sv.N, args)
	if err != nil {
		return err
	}
	if job.ID, err = store.CreateCronJob(ctx, job); err != nil {
		return err
	}
	if err := applyCron(ctx, h, sv, v, append(slices.Clone(jobs), job)); err != nil {
		if derr := store.DeleteCronJob(ctx, job.ID); derr != nil {
			h.logger().Error("forgetting a cron job that failed to apply failed", "err", derr)
		}
		restoreCron(ctx, h, sv, v, jobs)
		return err
	}
	return nil
}

func updateCron(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronJobArgs) error {
	sv, v, jobs, err := cronVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	i, err := findJob(jobs, args.JobID)
	if err != nil {
		return err
	}
	job, err := cronJob(sv.N, args)
	if err != nil {
		return err
	}
	next := slices.Clone(jobs)
	next[i] = job
	if err := applyCron(ctx, h, sv, v, next); err != nil {
		restoreCron(ctx, h, sv, v, jobs)
		return err
	}
	return store.UpdateCronJob(ctx, job)
}

func deleteCron(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronJobRef) error {
	sv, v, jobs, err := cronVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	i, err := findJob(jobs, args.JobID)
	if err != nil {
		return err
	}
	if err := applyCron(ctx, h, sv, v, slices.Delete(slices.Clone(jobs), i, i+1)); err != nil {
		restoreCron(ctx, h, sv, v, jobs)
		return err
	}
	return store.DeleteCronJob(ctx, args.JobID)
}

func runCron(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronJobRef) error {
	sv, v, jobs, err := cronVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if _, err := findJob(jobs, args.JobID); err != nil {
		return err
	}
	if sv.Status != state.VhostActive {
		return api.Errorf(api.CodeConflict, "vhost %s is %s; its jobs do not run", sv.ID, sv.Status)
	}
	unit := v.CronUnit(args.JobID) + ".service"
	if err := h.run(ctx, systemctl, "start", "--no-block", unit); err != nil {
		return h.applyFailed("starting "+unit, err)
	}
	return nil
}

// restoreCron puts the units back to jobs after a failed change; its own failure is logged,
// since the caller reports the first one and reconcile repairs the rest.
func restoreCron(ctx context.Context, h *Host, sv state.Vhost, v render.Vhost, jobs []state.CronJob) {
	if err := applyCron(ctx, h, sv, v, jobs); err != nil {
		h.logger().Error("restoring cron units failed", "vhost", sv.ID, "err", err)
	}
}

// applyCron makes the vhost's cron units match jobs: it writes theirs, stops and removes any
// other, reloads systemd when a file changed, and runs a job's timer only while the job is
// enabled and the vhost active. A suspended vhost's running jobs are stopped. The caller
// holds h.mu.
func applyCron(ctx context.Context, h *Host, sv state.Vhost, v render.Vhost, jobs []state.CronJob) error {
	active := sv.Status == state.VhostActive
	want := map[string]bool{}
	changed := false
	for _, j := range jobs {
		job, err := render.NewCronJob(j.ID, j.Schedule, j.Script, j.Args)
		if err != nil {
			return err
		}
		files, err := render.CronUnits(v, job)
		if err != nil {
			return err
		}
		for _, f := range files {
			want[f.Path] = true
			c, err := h.Files.Write(f)
			if err != nil {
				return h.applyFailed("writing "+f.Path, err)
			}
			changed = changed || c.Changed()
		}
	}
	existing, err := h.Files.List(unitDir, v.CronUnitPrefix())
	if err != nil {
		return h.applyFailed("listing cron units", err)
	}
	for _, p := range existing {
		if want[p] {
			continue
		}
		unit := strings.TrimPrefix(p, unitDir+"/")
		if strings.HasSuffix(unit, ".timer") {
			if err := h.run(ctx, systemctl, "disable", "--now", unit); err != nil {
				return h.applyFailed("stopping "+unit, err)
			}
		} else if err := h.run(ctx, systemctl, "stop", unit); err != nil {
			return h.applyFailed("stopping "+unit, err)
		}
		if _, err := h.Files.Remove(p); err != nil {
			return h.applyFailed("removing "+p, err)
		}
		changed = true
	}
	if changed {
		if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
			return h.applyFailed("reloading systemd", err)
		}
	}
	for _, j := range jobs {
		unit := v.CronUnit(j.ID)
		if active && j.Enabled {
			err = h.run(ctx, systemctl, "enable", "--now", unit+".timer")
		} else {
			err = h.run(ctx, systemctl, "disable", "--now", unit+".timer")
		}
		if err == nil && !active {
			err = h.run(ctx, systemctl, "stop", unit+".service")
		}
		if err != nil {
			return h.applyFailed("setting the timer of "+unit, err)
		}
	}
	return nil
}

func listCron(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) ([]CronJobView, error) {
	jobs, err := store.ListCronJobs(ctx, sv.N)
	if err != nil {
		return nil, err
	}
	out := make([]CronJobView, len(jobs))
	for i, j := range jobs {
		out[i] = CronJobView{ID: j.ID, Schedule: j.Schedule, Script: j.Script, Args: j.Args, Enabled: j.Enabled}
		if out[i].Args == nil {
			out[i].Args = []string{}
		}
	}
	if len(jobs) == 0 {
		return out, nil
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return nil, err
	}
	argv := []string{systemctl, "show", "--timestamp=unix",
		"-p", "Id", "-p", "LastTriggerUSec", "-p", "NextElapseUSecRealtime", "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStatus"}
	for _, j := range jobs {
		argv = append(argv, v.CronUnit(j.ID)+".timer", v.CronUnit(j.ID)+".service")
	}
	res, err := h.Run.Run(ctx, argv, system.Opts{})
	if err != nil {
		h.logger().Warn("reading cron job state failed", "vhost", sv.ID, "err", err)
		return out, nil
	}
	props := parseUnitProps(res.Stdout)
	for i, j := range jobs {
		unit := v.CronUnit(j.ID)
		timer, service := props[unit+".timer"], props[unit+".service"]
		out[i].LastRun = unixProp(timer["LastTriggerUSec"])
		out[i].NextRun = unixProp(timer["NextElapseUSecRealtime"])
		out[i].Running = service["ActiveState"] == "active" || service["ActiveState"] == "activating"
		if !out[i].LastRun.IsZero() {
			out[i].LastResult = service["Result"]
			out[i].ExitStatus, _ = strconv.Atoi(service["ExecMainStatus"])
		}
	}
	return out, nil
}

// parseUnitProps reads systemctl show output for several units, blocks separated by blank
// lines, keyed by each block's Id.
func parseUnitProps(out []byte) map[string]map[string]string {
	units := map[string]map[string]string{}
	cur := map[string]string{}
	flush := func() {
		if id := cur["Id"]; id != "" {
			units[id] = cur
		}
		cur = map[string]string{}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[k] = v
		}
	}
	flush()
	return units
}

// unixProp reads a --timestamp=unix value such as "@1764500000"; anything else is no time.
func unixProp(v string) time.Time {
	sec, err := strconv.ParseInt(strings.TrimPrefix(v, "@"), 10, 64)
	if !strings.HasPrefix(v, "@") || err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

// cronUnitOf returns the service unit of a job of a vhost the actor may see.
func cronUnitOf(ctx context.Context, store *state.Store, actor *api.Actor, ref CronJobRef) (string, error) {
	sv, err := loadSite(ctx, store, actor, ref.VhostID)
	if err != nil {
		return "", err
	}
	jobs, err := store.ListCronJobs(ctx, sv.N)
	if err != nil {
		return "", err
	}
	if _, err := findJob(jobs, ref.JobID); err != nil {
		return "", err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return "", err
	}
	return v.CronUnit(ref.JobID) + ".service", nil
}

func cronLog(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronJobRef) (CronLogView, error) {
	unit, err := cronUnitOf(ctx, store, actor, args)
	if err != nil {
		return CronLogView{}, err
	}
	lines, cursor, err := h.journalAfter(ctx, unit, "", cronLogRows)
	if err != nil {
		return CronLogView{}, h.applyFailed("reading the log of cron job "+strconv.FormatInt(args.JobID, 10), err)
	}
	return CronLogView{Lines: lines, Cursor: cursor}, nil
}

// followCronLog returns the job's journal lines after the cursor. A cursor the journal no longer
// knows, such as one from entries since vacuumed, starts again at the newest lines. A read that
// fails returns internal rather than apply_failed, since a follow runs every few seconds and each
// apply_failed raises an event for the owner.
func followCronLog(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args CronLogFollowArgs) (LogFollow, error) {
	unit, err := cronUnitOf(ctx, store, actor, args.CronJobRef)
	if err != nil {
		return LogFollow{}, err
	}
	lines, cursor, err := h.journalAfter(ctx, unit, args.Cursor, cronFollowRows)
	if api.AsError(err) != nil {
		return LogFollow{}, err
	}
	if err != nil && args.Cursor != "" {
		lines, cursor, err = h.journalAfter(ctx, unit, "", cronFollowRows)
		return LogFollow{Lines: lines, Cursor: cursor, Rotated: true}, err
	}
	return LogFollow{Lines: lines, Cursor: cursor}, err
}
