package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/applaunch"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	// appCheckTimeout bounds the check of a program's libraries.
	appCheckTimeout = time.Minute
	// appStartTimeout is how long a started program has to listen on its port.
	appStartTimeout = 30 * time.Second
	maxAppLogLines  = 1000
)

// AppArgs say what an app vhost (§22) runs.
type AppArgs struct {
	// Program is the program's path relative to the private folder, where it also runs.
	Program string   `json:"program"`
	Port    int      `json:"port"`
	Args    []string `json:"args,omitempty"`
	// Env is the program's whole environment; a null value keeps the one stored under its name.
	Env map[string]*string `json:"env,omitempty"`
	// Networks are the addresses and networks that may visit the app; empty lets everyone in.
	Networks []string `json:"networks,omitempty"`
}

// VhostAppArgs are the arguments of vhost.app.set.
type VhostAppArgs struct {
	VhostID string `json:"vhost_id"`
	AppArgs
}

// AppView is what an app vhost runs as the panel sees it. The environment's values never leave
// the agent.
type AppView struct {
	Program  string   `json:"program"`
	Port     int      `json:"port"`
	Args     []string `json:"args"`
	EnvNames []string `json:"env_names"`
	Networks []string `json:"networks"`
	// Started says the program has been started once, and so starts at boot.
	Started bool `json:"started"`
}

// VhostAppLogArgs are the arguments of vhost.app.log and its follow operations. Lines defaults
// to 200; Cursor is where an earlier read ended.
type VhostAppLogArgs struct {
	VhostID string `json:"vhost_id"`
	Lines   int    `json:"lines,omitempty"`
	Cursor  string `json:"cursor,omitempty"`
}

// AppLog is part of what an app's program printed, and the cursor after it.
type AppLog struct {
	Lines  []string `json:"lines"`
	Cursor string   `json:"cursor"`
}

func registerVhostApp(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.app.set", Class: agent.ClassAdmin, Long: true, Secrets: []string{"env"}, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostAppArgs](c)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: args.VhostID}, setApp(ctx, store, h, args)
	}})
	r.Register(agent.Op{Name: "vhost.app.restart", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		return VhostResult(args), restartApp(ctx, store, h, c.Actor, args.VhostID)
	}})
	log := func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostAppLogArgs](c)
		if err != nil {
			return nil, err
		}
		if args.Lines == 0 {
			args.Lines = defaultLogLines
		}
		if args.Lines < 1 || args.Lines > maxAppLogLines {
			return nil, api.Errorf(api.CodeInvalidArgument, "lines must be between 1 and %d", maxAppLogLines)
		}
		sv, err := loadApp(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		v, err := renderedVhost(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		lines, cursor, err := h.journalAfter(ctx, v.AppUnit(), args.Cursor, args.Lines)
		if err != nil {
			if api.AsError(err) != nil {
				return nil, err
			}
			return nil, h.applyFailed("reading the app's log", err)
		}
		return AppLog{Lines: lines, Cursor: cursor}, nil
	}
	r.Register(agent.Op{Name: "vhost.app.log", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: log})
	// A stream's first read is audited, so every stream leaves one entry; the reads after it are quiet.
	r.Register(agent.Op{Name: "vhost.app.log.follow.start", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: log})
	r.Register(agent.Op{Name: "vhost.app.log.follow", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Quiet: true, Handler: log})
}

func appView(a *state.App) *AppView {
	if a == nil {
		return nil
	}
	return &AppView{Program: a.Program, Port: a.Port, Args: append([]string{}, a.Args...),
		EnvNames: append([]string{}, slices.Sorted(maps.Keys(a.Env))...), Networks: append([]string{}, a.Networks...), Started: a.Started}
}

// loadApp is loadVhost for operations only an app vhost supports.
func loadApp(ctx context.Context, store *state.Store, actor *api.Actor, vhostID string) (state.Vhost, error) {
	sv, err := loadVhost(ctx, store, actor, vhostID)
	if err != nil {
		return state.Vhost{}, err
	}
	if !sv.IsApp() {
		return state.Vhost{}, api.Errorf(api.CodeConflict, "vhost %s runs no app", sv.ID)
	}
	return sv, nil
}

// checkApp validates an app's settings, taking the environment values args leaves out from old.
func checkApp(args AppArgs, old map[string]string) (state.App, error) {
	env := make(map[string]string, len(args.Env))
	for name, value := range args.Env {
		if value != nil {
			env[name] = *value
			continue
		}
		kept, ok := old[name]
		if !ok {
			return state.App{}, api.Errorf(api.CodeInvalidArgument, "environment setting %q has no value", name)
		}
		env[name] = kept
	}
	for _, err := range []error{validate.AppProgram(args.Program), validate.AppPort(args.Port), validate.AppArgs(args.Args), validate.AppEnv(env)} {
		if err != nil {
			return state.App{}, invalidArg(err)
		}
	}
	networks, err := validate.AppNetworks(args.Networks)
	if err != nil {
		return state.App{}, invalidArg(err)
	}
	return state.App{Program: args.Program, Port: args.Port, Args: args.Args, Env: env, Networks: networks}, nil
}

// createAppVhost builds an app vhost: the same user, private folder and SFTP jail as a redirect's
// private space, the program's unit, and a front that proxies to its port. The program is not
// started, since it is uploaded only once the vhost exists.
func createAppVhost(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostCreateArgs) (string, error) {
	// A program runs on the host's terms; the server has already held this admin to the admin gate.
	if actor == nil || actor.Role != api.RoleAdmin {
		return "", api.Errorf(api.CodeForbidden, "only an admin sets up an app")
	}
	if args.PHPVersion != "" || args.Database != "" || args.Redirect != nil {
		return "", api.Errorf(api.CodeInvalidArgument, "an app vhost has no PHP version, database or redirect")
	}
	if err := checkOwnerID(args.OwnerID); err != nil {
		return "", err
	}
	primary, aliases, err := canonicalDomains(args.PrimaryDomain, args.Aliases)
	if err != nil {
		return "", err
	}
	if err := h.notReserved(ctx, store, primary, aliases); err != nil {
		return "", err
	}
	app, err := checkApp(*args.App, nil)
	if err != nil {
		return "", err
	}
	limits, err := store.GetLimits(ctx, args.OwnerID)
	if err != nil {
		return "", err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.portFree(app.Port, noUser); err != nil {
		return "", err
	}
	sv, err := store.CreateAppVhost(ctx, args.OwnerID, app, primary, aliases)
	if errors.Is(err, state.ErrPortTaken) {
		return "", portTaken(app.Port)
	}
	if errors.Is(err, state.ErrConflict) {
		return "", api.Errorf(api.CodeConflict, "a domain is already in use")
	}
	if err != nil {
		return "", err
	}
	undo := &rollback{h: h}
	fail := func(err error) (string, error) {
		undo.run(context.WithoutCancel(ctx))
		return "", err
	}
	undo.add(func(ctx context.Context) error { return syncAppPorts(ctx, store, h, &ReconcileResult{}) })
	undo.add(func(ctx context.Context) error { return store.DeleteVhost(ctx, sv.N) })
	if args.AllowHTTP {
		if err := store.SetVhostAllowHTTP(ctx, sv.N, true); err != nil {
			return fail(err)
		}
		sv.AllowHTTP = true
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return fail(err)
	}
	l, err := render.NewLimits(sv.OwnerID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return fail(err)
	}
	if err := syncAppPorts(ctx, store, h, &ReconcileResult{}); err != nil {
		return fail(err)
	}
	if err := applyStorage(ctx, h, undo, sv, v, l, limits.DiskMB); err != nil {
		return fail(err)
	}
	if err := applyFront(ctx, h, undo, v, render.FrontOptions{TLS: render.TLSACME}); err != nil {
		return fail(err)
	}
	if err := store.SetVhostStatus(ctx, sv.N, state.VhostActive); err != nil {
		return fail(err)
	}
	// The vhost stands without its owner jail mount; the next sync or reconcile adds it.
	if err := syncOwnerJail(ctx, store, h, sv.OwnerID); err != nil {
		h.logger().Error("mounting a new vhost in its owner's jail failed", "vhost", sv.ID, "err", err)
	}
	return sv.ID, nil
}

// setApp changes what an app vhost runs and restarts a running program with it. A program that
// does not come up with the new settings gets the old ones back.
func setApp(ctx context.Context, store *state.Store, h *Host, args VhostAppArgs) error {
	sv, err := loadApp(ctx, store, nil, args.VhostID)
	if err != nil {
		return err
	}
	if sv.App.Started {
		if err := validate.AppProgram(args.Program); err != nil {
			return invalidArg(err)
		}
		if err := checkProgram(ctx, store, h, sv, args.Program); err != nil {
			return err
		}
	}
	sv, err = lockUsable(ctx, store, h, sv)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	app, err := checkApp(args.AppArgs, sv.App.Env)
	if err != nil {
		return err
	}
	app.Started = sv.App.Started
	if err := h.portFree(app.Port, sv.UID); err != nil {
		return err
	}
	next := sv
	next.App = &app
	v, err := renderedVhost(ctx, store, next)
	if err != nil {
		return err
	}
	unit, env, err := render.AppFiles(v)
	if err != nil {
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
	if err != nil {
		return err
	}

	undo := &rollback{h: h}
	fail := func(err error) error {
		undo.run(context.WithoutCancel(ctx))
		return err
	}
	undo.add(func(ctx context.Context) error { return syncAppPorts(ctx, store, h, &ReconcileResult{}) })
	if err := store.SetVhostApp(ctx, sv.N, app); errors.Is(err, state.ErrPortTaken) {
		return portTaken(app.Port)
	} else if err != nil {
		return err
	}
	undo.add(func(ctx context.Context) error { return store.SetVhostApp(ctx, sv.N, *sv.App) })
	if err := syncAppPorts(ctx, store, h, &ReconcileResult{}); err != nil {
		return fail(err)
	}

	running := sv.Status == state.VhostActive && app.Started
	reload := func(ctx context.Context) error {
		if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
			return h.applyFailed("reloading systemd", err)
		}
		if !running {
			return nil
		}
		if err := h.run(ctx, systemctl, "restart", v.AppUnit()); err != nil {
			return h.applyFailed("restarting "+v.AppUnit(), err)
		}
		return nil
	}
	changed := false
	undo.add(func(ctx context.Context) error {
		if !changed {
			return nil
		}
		return reload(ctx)
	})
	for _, f := range []render.File{unit, env} {
		change, err := h.Files.Write(f)
		if err != nil {
			return fail(h.applyFailed("writing "+f.Path, err))
		}
		undo.add(func(context.Context) error { return change.Restore() })
		changed = changed || change.Changed()
	}
	if changed {
		if err := reload(ctx); err != nil {
			return fail(err)
		}
		if running {
			if err := h.waitApp(ctx, sv.UID, app.Port); err != nil {
				return fail(err)
			}
		}
	}
	if err := applyFront(ctx, h, undo, v, opts); err != nil {
		return fail(err)
	}
	return nil
}

// restartApp starts an app's program, or restarts it, and waits until it answers. The first
// successful start makes it start at boot.
func restartApp(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) error {
	sv, err := loadApp(ctx, store, actor, vhostID)
	if err != nil {
		return err
	}
	if sv.Status != state.VhostActive {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	if err := checkProgram(ctx, store, h, sv, sv.App.Program); err != nil {
		return err
	}
	sv, err = lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	if sv.App.Started {
		if err := h.run(ctx, systemctl, "restart", v.AppUnit()); err != nil {
			return h.applyFailed("restarting "+v.AppUnit(), err)
		}
		return h.waitApp(ctx, sv.UID, sv.App.Port)
	}
	if err := h.portFree(sv.App.Port, sv.UID); err != nil {
		return err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "disable", "--now", v.AppUnit()) })
	fail := func(err error) error {
		undo.run(context.WithoutCancel(ctx))
		return err
	}
	if err := h.run(ctx, systemctl, "enable", "--now", v.AppUnit()); err != nil {
		return fail(h.applyFailed("starting "+v.AppUnit(), err))
	}
	if err := h.waitApp(ctx, sv.UID, sv.App.Port); err != nil {
		return fail(err)
	}
	app := *sv.App
	app.Started = true
	if err := store.SetVhostApp(ctx, sv.N, app); err != nil {
		return fail(err)
	}
	return nil
}

// checkProgram has paddock app check, as the vhost's user in its sandbox, find out whether the
// server can run program, and names what is missing.
func checkProgram(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, program string) error {
	argv, err := sandboxedArgv(ctx, store, sv, "app", "check", "-dir", BaseWWW+"/"+sv.ID+"/private", "-program", program)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, appCheckTimeout)
	defer cancel()
	const what = "checking the program"
	res, err := h.Run.Run(ctx, argv, system.Opts{})
	if err != nil {
		return h.applyFailed(what, err)
	}
	var found applaunch.Inspection
	if err := json.Unmarshal(res.Stdout, &found); err != nil {
		return h.applyFailed(what, fmt.Errorf("reading the check's result: %w", err))
	}
	if found.Problem != "" {
		return api.Errorf(api.CodeConflict, "%s", found.Problem)
	}
	if len(found.Missing) > 0 {
		lib, _, _ := strings.Cut(found.Missing[0], " ")
		return api.Errorf(api.CodeConflict, "%s needs libraries this server lacks: %s. On the server, dnf provides '*/%s' names the package of a missing one",
			program, strings.Join(found.Missing, ", "), filepath.Base(lib))
	}
	return nil
}

func portTaken(port int) error {
	return api.Errorf(api.CodeConflict, "port %d belongs to another app", port)
}

// waitApp waits until the program of the vhost user uid listens on port where the front reaches it.
func (h *Host) waitApp(ctx context.Context, uid, port int) error {
	limit := h.AppStartTimeout
	if limit == 0 {
		limit = appStartTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		ls, err := h.listeners(port)
		if err != nil {
			return h.applyFailed("reading the open ports", err)
		}
		if slices.ContainsFunc(ls, func(l listener) bool { return l.uid == uid && l.loopback }) {
			return nil
		}
		select {
		case <-ctx.Done():
			return api.Errorf(api.CodeApplyFailed, "the program did not listen on port %d within %s; its log may say why", port, limit)
		case <-tick.C:
		}
	}
}

// reconcileApp brings an app's program to the state its vhost calls for; changed says its unit
// or environment was rewritten.
func reconcileApp(ctx context.Context, h *Host, sv state.Vhost, v render.Vhost, changed bool) error {
	switch {
	case !sv.App.Started:
		return nil
	case sv.Status == state.VhostSuspended:
		return h.run(ctx, systemctl, "disable", "--now", v.AppUnit())
	}
	if err := h.run(ctx, systemctl, "enable", "--now", v.AppUnit()); err != nil {
		return err
	}
	if changed {
		return h.run(ctx, systemctl, "restart", v.AppUnit())
	}
	return nil
}

// setAppSuspended stops an app's program and has the front answer 503, or the reverse when by is
// empty, and records the change.
func setAppSuspended(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, by string) error {
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, by != "")
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	fail := func(err error) error {
		undo.run(context.WithoutCancel(ctx))
		return err
	}
	switchUnit := func() error {
		if !sv.App.Started {
			return nil
		}
		verb, reverse := "enable", "disable"
		if by != "" {
			verb, reverse = reverse, verb
		}
		undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, reverse, "--now", v.AppUnit()) })
		if err := h.run(ctx, systemctl, verb, "--now", v.AppUnit()); err != nil {
			return h.applyFailed("switching "+v.AppUnit(), err)
		}
		return nil
	}
	front := func() error { return applyFront(ctx, h, undo, v, opts) }
	// Visitors see the 503 page before the program stops, and the program before the front.
	steps := []func() error{front, switchUnit}
	if by == "" {
		slices.Reverse(steps)
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return fail(err)
		}
	}
	if err := store.SetVhostSuspension(ctx, sv.N, by); err != nil {
		return fail(err)
	}
	return nil
}

// teardownApp stops an app's program for good and frees its port. Its files go with
// teardownStorage and its front with teardownRedirect. The caller has marked the vhost deleting.
func teardownApp(ctx context.Context, store *state.Store, h *Host, v render.Vhost) error {
	if err := h.stopUnit(ctx, v.AppUnit()); err != nil {
		return err
	}
	unit, env, err := render.AppFiles(v)
	if err != nil {
		return err
	}
	for _, f := range []render.File{unit, env} {
		if _, err := h.Files.Remove(f.Path); err != nil {
			return h.applyFailed("removing "+f.Path, err)
		}
	}
	return syncAppPorts(ctx, store, h, &ReconcileResult{})
}
