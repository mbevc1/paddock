package ops

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// ReconcileResult reports what a reconcile changed and what it could not fix.
type ReconcileResult struct {
	Vhosts  int      `json:"vhosts"`
	Changed []string `json:"changed"`
	Errors  []string `json:"errors"`
}

// registerReconcile adds reconcile.all for admins, run as a job, and reconcile.run for the
// root CLI (paddock reconcile -all), which waits for the answer on its connection.
func registerReconcile(r *agent.Registry, store *state.Store, h *Host) {
	handler := func(ctx context.Context, _ *agent.Call) (any, error) {
		res, err := Reconcile(ctx, store, h)
		if err != nil {
			return nil, err
		}
		if len(res.Errors) > 0 {
			return nil, api.Errorf(api.CodeApplyFailed, "reconcile left %s: %s", problems(len(res.Errors)), strings.Join(res.Errors, "; "))
		}
		return res, nil
	}
	r.Register(agent.Op{Name: "reconcile.all", Class: agent.ClassAdmin, Long: true, Handler: handler})
	r.Register(agent.Op{Name: "reconcile.run", Class: agent.ClassRoot, Handler: handler})
}

// maxProblem bounds the cause reported for one reconcile problem.
const maxProblem = 300

// problem names a reconcile step that failed and why, on one line, for the admins' notice.
// Reconcile's commands handle no secrets, so their messages may be shown.
func problem(what string, err error) string {
	if err == nil {
		return what
	}
	msg := err.Error()
	if e := api.AsError(err); e != nil {
		msg = e.Message
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > maxProblem {
		msg = strings.ToValidUTF8(msg[:maxProblem], "") + "..."
	}
	return what + ": " + msg
}

func problems(n int) string {
	if n == 1 {
		return "1 problem"
	}
	return fmt.Sprintf("%d problems", n)
}

// reconciler collects one reconcile's file changes.
type reconciler struct {
	h       *Host
	res     *ReconcileResult
	changed []*render.Change
}

func (r *reconciler) write(f render.File) (*render.Change, error) {
	c, err := r.h.Files.Write(f)
	if err != nil {
		return nil, err
	}
	if c.Changed() {
		r.changed = append(r.changed, c)
		r.res.Changed = append(r.res.Changed, f.Path)
	}
	return c, nil
}

// unitRefresh is how a running vhost picks up rewritten files: a changed config is checked
// and reloaded gracefully, so requests in flight finish; a changed unit or drop-in needs a
// restart. A nil config change means the file is unchanged.
type unitRefresh struct {
	httpdConf, fpmConf       *render.Change
	restartHTTPD, restartFPM bool
	// restartApp is set when an app's unit or environment changed.
	restartApp bool
}

// Reconcile re-renders and re-applies everything in state.db. It repairs files,
// directories, and unit states; it does not recreate Linux users or databases, which it
// reports instead. A vhost that cannot be repaired does not stop the others.
func Reconcile(ctx context.Context, store *state.Store, h *Host) (ReconcileResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	res, err := reconcileOwner(ctx, store, h, 0)
	if err != nil {
		return res, err
	}
	if err := reconcilePMA(ctx, store, h); err != nil {
		h.logger().Error("reconcile: phpMyAdmin", "err", err)
		res.Errors = append(res.Errors, problem("phpMyAdmin", err))
	}
	if err := reconcileDBTuning(ctx, store, h, &res); err != nil {
		h.logger().Error("reconcile: MariaDB settings", "err", err)
		res.Errors = append(res.Errors, problem("MariaDB settings", err))
	}
	if err := reconcileDBListen(ctx, store, h, &res); err != nil {
		h.logger().Error("reconcile: MariaDB listen addresses", "err", err)
		res.Errors = append(res.Errors, problem("MariaDB listen addresses", err))
	}
	if err := reconcileFirewall(ctx, store, h, &res); err != nil {
		h.logger().Error("reconcile: firewall rules", "err", err)
		res.Errors = append(res.Errors, problem("firewall rules", err))
	}
	if err := reconcileAppPortLabels(ctx, store, h, &res); err != nil {
		h.logger().Error("reconcile: SELinux app ports", "err", err)
		res.Errors = append(res.Errors, problem("SELinux app ports", err))
	}
	if err := reconcileSendmail(ctx, store, h, &res); err != nil {
		h.logger().Error("reconcile: SELinux mail ports", "err", err)
		res.Errors = append(res.Errors, problem("SELinux mail ports", err))
	}
	return res, nil
}

// reconcileOwner reconciles one owner's vhosts, or every vhost for owner 0, which also
// rewrites the FPM unit templates that all owners share. The caller holds h.mu.
func reconcileOwner(ctx context.Context, store *state.Store, h *Host, ownerID int64) (ReconcileResult, error) {
	res := ReconcileResult{Changed: []string{}, Errors: []string{}}
	rc := &reconciler{h: h, res: &res}
	fail := func(what string, err error) {
		h.logger().Error("reconcile: "+what, "err", err)
		res.Errors = append(res.Errors, problem(what, err))
	}

	var versions []string
	if ownerID == 0 {
		var err error
		if versions, err = store.ListPHPVersions(ctx); err != nil {
			return res, err
		}
	}
	fpmUnitChanged := map[string]bool{}
	for _, ver := range versions {
		p, err := render.NewPHP(ver)
		if err != nil {
			return res, err
		}
		unit, err := render.FPMUnit(p)
		if err != nil {
			return res, err
		}
		c, err := rc.write(unit)
		if err != nil {
			fail("writing "+unit.Path, err)
			continue
		}
		fpmUnitChanged[ver] = c.Changed()
	}

	vhosts, err := store.ListVhosts(ctx, ownerID)
	if err != nil {
		return res, err
	}
	type plan struct {
		sv      state.Vhost
		v       render.Vhost
		refresh unitRefresh
	}
	var plans, storage []plan
	frontStart := 0
	var frontChanges []*render.Change
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
			fail(fmt.Sprintf("vhost %s is %s; resolve it before reconciling", sv.ID, sv.Status), nil)
			continue
		}
		res.Vhosts++
		var v render.Vhost
		var refresh unitRefresh
		if sv.HasFiles() {
			v, refresh, err = reconcileVhostFiles(ctx, store, rc, sv)
		} else {
			v, err = renderedVhost(ctx, store, sv)
		}
		if err != nil {
			fail("vhost "+sv.ID, err)
			continue
		}
		frontStart = len(rc.changed)
		opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
		if err != nil {
			fail("vhost "+sv.ID, err)
			continue
		}
		front, err := render.Front(v, opts)
		if err != nil {
			fail("vhost "+sv.ID, err)
			continue
		}
		if _, err := rc.write(front); err != nil {
			fail("writing "+front.Path, err)
			continue
		}
		frontChanges = append(frontChanges, rc.changed[frontStart:]...)
		if !sv.IsSite() {
			if sv.HasFiles() {
				storage = append(storage, plan{sv: sv, v: v, refresh: refresh})
			}
			continue
		}
		refresh.restartFPM = refresh.restartFPM || fpmUnitChanged[sv.PHPVersion]
		plans = append(plans, plan{sv: sv, v: v, refresh: refresh})
	}

	libraries, err := store.ListOwnerLibraries(ctx, ownerID)
	if err != nil {
		return res, err
	}
	for _, id := range libraries {
		if err := reconcileOwnerLibrary(ctx, store, h, id); err != nil {
			fail(fmt.Sprintf("library of owner %d", id), err)
		}
	}
	accounts, err := store.ListOwnerAccounts(ctx, ownerID)
	if err != nil {
		return res, err
	}
	for _, a := range accounts {
		if err := reconcileOwnerAccount(ctx, store, rc, a.OwnerID); err != nil {
			fail(fmt.Sprintf("SFTP account of owner %d", a.OwnerID), err)
		}
	}

	if len(rc.changed) > 0 {
		if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
			return res, h.applyFailed("reloading systemd", err)
		}
	}
	if len(plans) > 0 {
		argv := []string{systemdTmpfiles, "--create"}
		for _, p := range plans {
			argv = append(argv, "/etc/tmpfiles.d/paddock-"+p.sv.ID+".conf")
		}
		if err := h.run(ctx, argv...); err != nil {
			fail("creating FPM socket directories", err)
		}
	}

	for _, p := range plans {
		if err := reconcileUnits(ctx, h, p.sv, p.v, p.refresh); err != nil {
			fail("units of "+p.sv.ID, err)
		}
	}
	for _, p := range storage {
		if err := h.run(ctx, systemctl, "enable", "--now", p.v.JailMountUnit()); err != nil {
			fail("jail mount of "+p.sv.ID, err)
		}
		limits, err := store.GetLimits(ctx, p.sv.OwnerID)
		if err == nil {
			err = alignDiskLimit(ctx, store, h, p.sv, limits.DiskMB)
		}
		if err != nil {
			fail("disk limit of "+p.sv.ID, err)
		}
		if p.sv.IsApp() {
			if err := reconcileApp(ctx, h, p.sv, p.v, p.refresh.restartApp); err != nil {
				fail("app of "+p.sv.ID, err)
			}
		}
	}

	for _, p := range plans {
		limits, err := store.GetLimits(ctx, p.sv.OwnerID)
		if err != nil {
			fail("limits of "+p.sv.ID, err)
			continue
		}
		changed, err := alignConnectionLimits(ctx, store, h, p.sv, limits.MaxUserConnections)
		for _, name := range changed {
			res.Changed = append(res.Changed, "MariaDB user "+name)
		}
		if err != nil {
			fail("DB connection limits of "+p.sv.ID, err)
		}
		if err := alignDiskLimit(ctx, store, h, p.sv, limits.DiskMB); err != nil {
			fail("disk limit of "+p.sv.ID, err)
		}
		jobs, err := store.ListCronJobs(ctx, p.sv.N)
		if err == nil {
			err = applyCron(ctx, h, p.sv, p.v, jobs)
		}
		if err != nil {
			fail("cron jobs of "+p.sv.ID, err)
		}
	}
	if ownerID != 0 && len(plans) > 0 {
		if err := syncRemoteIfAny(ctx, store, h); err != nil {
			fail("remote DB accounts", err)
		}
	}

	if len(frontChanges) > 0 {
		if err := h.run(ctx, apachectl, "configtest"); err != nil {
			for i := len(frontChanges) - 1; i >= 0; i-- {
				if rerr := frontChanges[i].Restore(); rerr != nil {
					h.logger().Error("restoring a front config failed", "err", rerr)
				}
			}
			fail("front config failed apachectl configtest; front changes were restored", err)
		} else if err := h.run(ctx, systemctl, "reload", "httpd.service"); err != nil {
			fail("reloading the front Apache", err)
		}
	}
	return res, nil
}

// reconcileVhostFiles restores a vhost's directories and files, and reports what its running
// units must do to pick them up.
func reconcileVhostFiles(ctx context.Context, store *state.Store, rc *reconciler, sv state.Vhost) (render.Vhost, unitRefresh, error) {
	h := rc.h
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return render.Vhost{}, unitRefresh{}, err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return render.Vhost{}, unitRefresh{}, err
	}
	l, err := render.NewLimits(sv.OwnerID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return render.Vhost{}, unitRefresh{}, err
	}

	if err := h.FS.Mkdir(BaseWWW, sv.ID, siteDirMode, 0, sv.UID); err != nil {
		return v, unitRefresh{}, err
	}
	dirs, files := vhostSubdirs, vhostFiles
	if !sv.IsSite() {
		dirs, files = storageSubdirs, storageFiles
	}
	for _, d := range dirs {
		if err := h.FS.Mkdir(BaseWWW, sv.ID+"/"+d.name, d.mode, sv.UID, sv.UID); err != nil {
			return v, unitRefresh{}, err
		}
	}
	if err := h.FS.Mkdir(BaseJail, sv.ID, 0o755, 0, 0); err != nil {
		return v, unitRefresh{}, err
	}
	if err := h.FS.EnsureDir(BaseJail, sv.ID+"/"+v.Primary(), 0o755, 0, 0); err != nil {
		return v, unitRefresh{}, err
	}

	rendered, err := files(v, l)
	if err != nil {
		return v, unitRefresh{}, err
	}
	var ref unitRefresh
	var appUnit, appEnv string
	if sv.IsApp() {
		unit, env, err := render.AppFiles(v)
		if err != nil {
			return v, unitRefresh{}, err
		}
		appUnit, appEnv = unit.Path, env.Path
	}
	for _, f := range rendered {
		c, err := rc.write(f)
		if err != nil {
			return v, unitRefresh{}, err
		}
		if !c.Changed() {
			continue
		}
		switch f.Path {
		case "/etc/paddock/httpd/" + sv.ID + ".conf":
			ref.httpdConf = c
		case "/etc/paddock/fpm/" + sv.ID + ".conf":
			ref.fpmConf = c
		case dropInPath(v.HTTPDUnit()):
			ref.restartHTTPD = true
		case dropInPath(v.FPMUnit()):
			ref.restartFPM = true
		case appUnit, appEnv:
			ref.restartApp = true
		}
	}

	acct, err := store.AccessAccountOf(ctx, sv.N)
	if errors.Is(err, state.ErrNotFound) {
		return v, ref, nil
	}
	if err != nil {
		return v, ref, err
	}
	keys, err := store.ListSSHKeys(ctx, acct.Name)
	if err != nil {
		return v, ref, err
	}
	ak, err := render.AuthorizedKeys(v, activeKeys(keys))
	if err != nil {
		return v, ref, err
	}
	change, err := rc.write(ak)
	if err != nil {
		return v, ref, err
	}
	if err := endSessionsIfDropped(ctx, rc.h, change, ak.Data, v.UID(), v.ID()); err != nil {
		return v, ref, err
	}
	// Enabling an owner unlocks before it clears the flag, so only a lock can be missing.
	owner, err := store.GetOwner(ctx, sv.OwnerID)
	if err != nil {
		return v, ref, err
	}
	if owner.Disabled {
		if err := h.run(ctx, usermod, "-G", accessGroups(true), sv.ID); err != nil {
			return v, ref, h.applyFailed("locking the SFTP account of "+sv.ID, err)
		}
	}
	return v, ref, nil
}

// alignDiskLimit sets the vhost's XFS hard limit to the owner's disk_mb, unless the usage
// scan has frozen the owner's vhosts at their current size.
func alignDiskLimit(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, diskMB int) error {
	q, err := store.GetQuotaState(ctx, sv.OwnerID)
	if err != nil || q.Enforced {
		return err
	}
	return h.run(ctx, xfsQuota, "-x", "-c", fmt.Sprintf("limit -p bhard=%dm %d", diskMB, sv.N), BaseWWW)
}

// legacyJailDir is the directory every vhost's files were mounted at in its jail before the
// jail named it after the primary domain.
const legacyJailDir = "site"

func legacyJailUnit(id string) string {
	return render.MountUnitName(BaseJail + "/" + id + "/" + legacyJailDir)
}

// removeLegacyJailMount moves a vhost off the old jail directory: it stops and disables that
// mount while its unit file still exists, so no enablement link is left behind, then removes
// the unit file and the empty directory. RemoveTree refuses while anything is mounted there.
func removeLegacyJailMount(ctx context.Context, h *Host, id string) error {
	ok, err := h.FS.Exists(BaseJail, id+"/"+legacyJailDir)
	if err != nil || !ok {
		return err
	}
	unit := legacyJailUnit(id)
	if err := h.stopUnit(ctx, unit); err != nil {
		return api.Errorf(api.CodeApplyFailed, "unmounting the old site folder failed, so it was left in place; "+
			"an open SFTP session can hold it: close the session, then run paddock reconcile --all")
	}
	if _, err := h.Files.Remove("/etc/systemd/system/" + unit); err != nil {
		return err
	}
	if err := h.FS.RemoveTree(BaseJail, id+"/"+legacyJailDir); err != nil {
		return err
	}
	return h.run(ctx, systemctl, "daemon-reload")
}

func dropInPath(unit string) string { return "/etc/systemd/system/" + unit + ".d/10-sandbox.conf" }

// reconcileUnits brings a vhost's units to the state its status calls for. A rewritten config
// that fails its check is restored, so the running unit keeps serving the previous one.
func reconcileUnits(ctx context.Context, h *Host, sv state.Vhost, v render.Vhost, ref unitRefresh) error {
	if err := removeLegacyJailMount(ctx, h, sv.ID); err != nil {
		return err
	}
	if err := h.run(ctx, systemctl, "enable", "--now", v.JailMountUnit()); err != nil {
		return err
	}
	if sv.Status == state.VhostSuspended {
		for _, u := range []string{v.HTTPDUnit(), v.FPMUnit()} {
			if err := h.run(ctx, systemctl, "disable", "--now", u); err != nil {
				return err
			}
		}
		return nil
	}
	var problems []error
	if ref.fpmConf != nil {
		fpm, err := h.Platform.PHPFPMBinary(sv.PHPVersion)
		if err != nil {
			return err
		}
		uid := strconv.Itoa(sv.UID)
		// php-fpm -t refuses to test a pool without a user when run as root.
		if err := h.run(ctx, setpriv, "--reuid="+uid, "--regid="+uid, "--clear-groups", "--",
			fpm, "-t", "--fpm-config", "/etc/paddock/fpm/"+sv.ID+".conf"); err != nil {
			problems = append(problems, restoreConfig(h, ref.fpmConf, "checking the FPM config of "+sv.ID, err))
			ref.fpmConf = nil
		}
	}
	if ref.httpdConf != nil {
		if err := h.run(ctx, httpd, "-t", "-f", "/etc/paddock/httpd/"+sv.ID+".conf"); err != nil {
			problems = append(problems, restoreConfig(h, ref.httpdConf, "checking the backend config of "+sv.ID, err))
			ref.httpdConf = nil
		}
	}
	for _, u := range []struct {
		unit    string
		conf    *render.Change
		restart bool
	}{
		{v.FPMUnit(), ref.fpmConf, ref.restartFPM},
		{v.HTTPDUnit(), ref.httpdConf, ref.restartHTTPD},
	} {
		if err := h.run(ctx, systemctl, "enable", "--now", u.unit); err != nil {
			return errors.Join(append(problems, err)...)
		}
		var err error
		switch {
		case u.restart:
			err = h.run(ctx, systemctl, "restart", u.unit)
		case u.conf != nil:
			err = h.run(ctx, systemctl, "reload", u.unit)
		}
		if err != nil {
			return errors.Join(append(problems, err)...)
		}
	}
	return errors.Join(problems...)
}

// restoreConfig puts back a config that failed its check and returns the check's error.
func restoreConfig(h *Host, c *render.Change, what string, err error) error {
	if rerr := c.Restore(); rerr != nil {
		h.logger().Error("restoring a config that failed its check failed", "err", rerr)
	}
	return h.applyFailed(what, err)
}

// ReconcileOnVersionChange reconciles once per agent version, so files a new release renders
// differently reach every vhost after an upgrade. Problems become an event for admins; a
// reconcile that stops early is retried at the next start.
func ReconcileOnVersionChange(ctx context.Context, store *state.Store, h *Host, version string) error {
	last, err := store.ReconciledVersion(ctx)
	if err != nil || last == version {
		return err
	}
	res, err := Reconcile(ctx, store, h)
	if err != nil {
		msg := fmt.Sprintf("Reconciling vhosts for version %s stopped: %v. The agent retries at its next start.", version, err)
		if _, eerr := store.AppendEvent(ctx, state.Event{Kind: state.EventApplyFailed, Message: msg}); eerr != nil {
			return errors.Join(err, eerr)
		}
		return err
	}
	if len(res.Errors) > 0 {
		msg := fmt.Sprintf("Reconciling vhosts for version %s left %s: %s", version, problems(len(res.Errors)), strings.Join(res.Errors, "; "))
		if _, err := store.AppendEvent(ctx, state.Event{Kind: state.EventApplyFailed, Message: msg}); err != nil {
			return err
		}
	}
	h.logger().Info("reconciled for a new version", "version", version, "previous", last,
		"vhosts", res.Vhosts, "changed", len(res.Changed), "problems", len(res.Errors))
	return store.SetReconciledVersion(ctx, version)
}

// reconcileOwnerAccount restores the owner account's jail and its mounts, keys and login slice,
// and its lock while the owner is disabled. Like vhosts, it does not recreate the Linux user.
func reconcileOwnerAccount(ctx context.Context, store *state.Store, rc *reconciler, ownerID int64) error {
	h := rc.h
	name, uid, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return err
	}
	if err := h.FS.Mkdir(BaseJail, name, 0o755, 0, 0); err != nil {
		return err
	}
	keys, err := store.ListOwnerAccountKeys(ctx, ownerID)
	if err != nil {
		return err
	}
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k.PublicKey
	}
	ak, err := render.OwnerAuthorizedKeys(ownerID, lines)
	if err != nil {
		return err
	}
	change, err := rc.write(ak)
	if err != nil {
		return err
	}
	if err := endSessionsIfDropped(ctx, h, change, ak.Data, uid, name); err != nil {
		return err
	}
	limits, err := store.GetLimits(ctx, ownerID)
	if err != nil {
		return err
	}
	l, err := render.NewLimits(ownerID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return err
	}
	slice, err := render.OwnerUserSliceDropIn(l)
	if err != nil {
		return err
	}
	if _, err := rc.write(slice); err != nil {
		return err
	}
	owner, err := store.GetOwner(ctx, ownerID)
	if err != nil {
		return err
	}
	if owner.Disabled {
		if err := h.run(ctx, usermod, "-G", accessGroups(true), name); err != nil {
			return h.applyFailed("locking "+name, err)
		}
	}
	return syncOwnerJail(ctx, store, h, ownerID)
}
