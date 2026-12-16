package ops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/pma"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	gpgv = "/usr/bin/gpgv"
	// PMAKeyring holds the phpMyAdmin release signing keys; the RPM installs it.
	PMAKeyring = "/usr/share/paddock/phpmyadmin.keyring"
	// PMACheckInterval is how often the agent looks for a new release once one is installed.
	PMACheckInterval = 24 * time.Hour
	maxPMAArchive    = 64 << 20
	maxPMASignature  = 64 << 10
	pmaReleases      = "releases"
	pmaDownloads     = "downloads"
	pmaCurrent       = "current"
	pmaSecret        = "secret"
)

// pmaLimits bound a release archive once unpacked; a release is about 60 MB in 10,000 files.
var pmaLimits = transfer.Limits{MaxEntries: 50_000, MaxBytes: 512 << 20}

// pmaWritable are the site's folders its user writes to.
var pmaWritable = []string{"tmp", "sessions", "logs"}

// PMAView is pma.status's result.
type PMAView struct {
	Enabled    bool   `json:"enabled"`
	Hostname   string `json:"hostname"`
	PHPVersion string `json:"php_version,omitempty"`
	PHPRetired bool   `json:"php_retired,omitempty"`
	Current    string `json:"current,omitempty"`
	Previous   string `json:"previous,omitempty"`
	Latest     string `json:"latest,omitempty"`
	// UpdateAvailable says Latest is newer than Current and can be installed.
	UpdateAvailable bool `json:"update_available,omitempty"`
	// NeedsPHP is the PHP range of the release the site runs, or would install before it has
	// one, as its maintainers publish it; PHPMissing says no installed, unretired version is in it.
	NeedsPHP   string `json:"needs_php,omitempty"`
	PHPMissing bool   `json:"php_missing,omitempty"`
	// UpdatePHPMissing says no installed, unretired PHP version runs Latest, so updating fails.
	UpdatePHPMissing bool `json:"update_php_missing,omitempty"`
	// NewerMajor is a release that needs a Paddock update first.
	NewerMajor string     `json:"newer_major,omitempty"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
	// Cert is the site's certificate while it is enabled.
	Cert *CertStatus `json:"cert,omitempty"`
}

// PMAEnableArgs are the arguments of pma.enable. PanelHost is the panel's own hostname, where
// phpMyAdmin sends people to sign in and out.
type PMAEnableArgs struct {
	Hostname  string `json:"hostname"`
	PanelHost string `json:"panel_host"`
}

// RegisterPMA adds the phpMyAdmin site's operations, all for admins.
func RegisterPMA(r *agent.Registry, store *state.Store, h *Host) {
	registerPMALogin(r, store, h)
	r.Register(agent.Op{Name: "pma.status", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return pmaStatus(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "pma.check", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		if err := checkPMA(ctx, store, h); err != nil {
			return nil, err
		}
		return pmaStatus(ctx, store, h)
	}})
	locked := func(fn func(context.Context, *agent.Call) error) agent.Handler {
		return func(ctx context.Context, c *agent.Call) (any, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if err := fn(ctx, c); err != nil {
				return nil, err
			}
			return pmaStatus(ctx, store, h)
		}
	}
	r.Register(agent.Op{Name: "pma.enable", Class: agent.ClassAdmin, Long: true, Handler: locked(func(ctx context.Context, c *agent.Call) error {
		args, err := agent.DecodeArgs[PMAEnableArgs](c)
		if err != nil {
			return err
		}
		return enablePMA(ctx, store, h, args)
	})})
	r.Register(agent.Op{Name: "pma.disable", Class: agent.ClassAdmin, Long: true, Handler: locked(func(ctx context.Context, _ *agent.Call) error {
		return disablePMA(ctx, store, h)
	})})
	r.Register(agent.Op{Name: "pma.update", Class: agent.ClassAdmin, Long: true, Handler: locked(func(ctx context.Context, _ *agent.Call) error {
		return updatePMA(ctx, store, h)
	})})
	r.Register(agent.Op{Name: "pma.rollback", Class: agent.ClassAdmin, Long: true, Handler: locked(func(ctx context.Context, _ *agent.Call) error {
		return rollbackPMA(ctx, store, h)
	})})
}

func pmaStatus(ctx context.Context, store *state.Store, h *Host) (PMAView, error) {
	p, err := store.GetPMA(ctx)
	if err != nil {
		return PMAView{}, err
	}
	v := PMAView{Enabled: p.Enabled, Hostname: p.Hostname, PHPVersion: p.PHPVersion, Current: p.Current,
		Previous: p.Previous, Latest: p.Latest, NewerMajor: p.NewerMajor}
	if p.PHPVersion != "" {
		v.PHPRetired = validate.PHPRetired(p.PHPVersion)
	}
	if !p.CheckedAt.IsZero() {
		v.CheckedAt = &p.CheckedAt
	}
	v.UpdateAvailable = newerRelease(p.Current, p.Latest)
	v.NeedsPHP = p.CurrentPHP
	if p.Current == "" {
		v.NeedsPHP = p.LatestPHP
	}
	if v.NeedsPHP != "" {
		php, err := installedPHPFor(ctx, store, v.NeedsPHP)
		if err != nil {
			return PMAView{}, err
		}
		v.PHPMissing = php == ""
	}
	if v.UpdateAvailable && p.Current != "" {
		php, err := installedPHPFor(ctx, store, p.LatestPHP)
		if err != nil {
			return PMAView{}, err
		}
		v.UpdatePHPMissing = php == ""
	}
	if p.Enabled {
		v.Cert = pmaCert(ctx, store, h, p.Hostname)
	}
	return v, nil
}

// newerRelease reports whether latest is a supported release newer than current, or the
// first one when nothing is installed.
func newerRelease(current, latest string) bool {
	l, err := pma.ParseVersion(latest)
	if err != nil || !l.Supported() {
		return false
	}
	c, err := pma.ParseVersion(current)
	return err != nil || c.Less(l)
}

func pmaCert(ctx context.Context, store *state.Store, h *Host, hostname string) *CertStatus {
	out := &CertStatus{Source: state.CertACME}
	domains, err := certDomains(ctx, store, h)
	if err != nil {
		h.logger().Warn("reading md-status failed", "err", err)
		out.Error = "certificate status unavailable"
		return out
	}
	for _, d := range domains {
		if d.Name != hostname {
			continue
		}
		out.State, out.Error = d.State, d.Error
		out.LastRun, out.NextRun, out.Errors, out.Log = d.RenewalRun, d.NextRun, d.Errors, d.Log
		out.Staged = d.Staged
		if !d.NotAfter.IsZero() {
			out.NotAfter = &d.NotAfter
		}
	}
	return out
}

func (h *Host) httpClient() *http.Client {
	if h.HTTP != nil {
		return h.HTTP
	}
	return defaultHTTP
}

var defaultHTTP = &http.Client{Timeout: 5 * time.Minute}

// fetch writes the body at url to w, refusing more than limit bytes.
func (h *Host) fetch(ctx context.Context, url string, limit int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Paddock")
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return err
}

func (h *Host) pmaIndexURL() string {
	if h.PMAIndexURL != "" {
		return h.PMAIndexURL
	}
	return pma.IndexURL
}

func (h *Host) pmaFilesURL() string {
	if h.PMAFilesURL != "" {
		return h.PMAFilesURL
	}
	return pma.FilesURL
}

// checkPMA reads the release index and records the newest release. Admins hear about a release
// newer than the installed one once.
func checkPMA(ctx context.Context, store *state.Store, h *Host) error {
	var body strings.Builder
	if err := h.fetch(ctx, h.pmaIndexURL(), 1<<20, &body); err != nil {
		return h.applyFailed("checking for phpMyAdmin releases", err)
	}
	releases, err := pma.ParseIndex([]byte(body.String()))
	if err != nil {
		return h.applyFailed("checking for phpMyAdmin releases", err)
	}
	newest, newer := pma.Newest(releases)
	latest, newerMajor := "", ""
	if !newest.Version.IsZero() {
		latest = newest.Version.String()
	}
	if newer != nil {
		newerMajor = newer.Version.String()
	}
	if err := store.SetPMACheck(ctx, latest, newest.PHPVersions, newerMajor, h.now()); err != nil {
		return err
	}
	p, err := store.GetPMA(ctx)
	if err != nil {
		return err
	}
	if p.Current == "" || !newerRelease(p.Current, latest) || p.Notified == latest {
		return nil
	}
	msg := fmt.Sprintf("phpMyAdmin %s is available; %s is installed. Update it on the phpMyAdmin page.", latest, p.Current)
	if _, err := store.AppendEvent(ctx, state.Event{Kind: state.EventPMARelease, Message: msg}); err != nil {
		return err
	}
	return store.SetPMANotified(ctx, latest)
}

// PMACheckLoop checks for releases every interval while one is installed, so a host that never
// enables phpMyAdmin never contacts phpmyadmin.net.
func PMACheckLoop(ctx context.Context, store *state.Store, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p, err := store.GetPMA(ctx)
		if err != nil || p.Current == "" {
			continue
		}
		if err := checkPMA(ctx, store, h); err != nil && ctx.Err() == nil {
			log.Warn("phpMyAdmin release check failed", "err", err)
		}
	}
}

// pmaUser returns the UID and GID of the site's user.
func (h *Host) pmaUser() (int, int, error) {
	if h.LookupUser != nil {
		return h.LookupUser(render.PMAUser)
	}
	u, err := user.Lookup(render.PMAUser)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	return uid, gid, err
}

// installPMARelease downloads release v, checks its signature against the pinned keyring, and
// unpacks it into releases/<v>, without its setup folder and with a config.inc.php that
// includes the rendered config. A release already unpacked is kept as it is.
func installPMARelease(ctx context.Context, h *Host, v pma.Version) error {
	rel := pmaReleases + "/" + v.String()
	if ok, err := h.FS.Exists(BasePMA, rel); err != nil || ok {
		return err
	}
	if err := h.FS.EnsureBase(BasePMA, 0o755); err != nil {
		return h.applyFailed("creating "+BasePMA, err)
	}
	for _, d := range []struct {
		name string
		mode fs.FileMode
	}{{pmaReleases, 0o755}, {pmaDownloads, 0o700}} {
		if err := h.FS.Mkdir(BasePMA, d.name, d.mode, 0, 0); err != nil {
			return h.applyFailed("creating "+d.name, err)
		}
	}
	root, err := h.FS.open(BasePMA)
	if err != nil {
		return err
	}
	defer root.Close()

	archive := pmaDownloads + "/" + v.Archive()
	defer func() { _ = root.Remove(archive) }()
	defer func() { _ = root.Remove(archive + ".asc") }()
	url := v.ArchiveURL(h.pmaFilesURL())
	if err := download(ctx, h, root, url, archive, maxPMAArchive); err != nil {
		return h.applyFailed("downloading phpMyAdmin "+v.String(), err)
	}
	if err := download(ctx, h, root, url+".asc", archive+".asc", maxPMASignature); err != nil {
		return h.applyFailed("downloading the signature of phpMyAdmin "+v.String(), err)
	}
	if err := h.run(ctx, gpgv, "--keyring", PMAKeyring, BasePMA+"/"+archive+".asc", BasePMA+"/"+archive); err != nil {
		return h.applyFailed("verifying the signature of phpMyAdmin "+v.String(), err)
	}

	staging := pmaReleases + "/." + v.String() + ".paddock-new"
	if err := root.RemoveAll(staging); err != nil {
		return err
	}
	defer func() { _ = root.RemoveAll(staging) }()
	if err := root.Mkdir(staging, 0o755); err != nil {
		return err
	}
	if err := unpackPMA(root, archive, staging); err != nil {
		return h.applyFailed("unpacking phpMyAdmin "+v.String(), err)
	}
	top := staging + "/" + v.Dir()
	if err := root.RemoveAll(top + "/setup"); err != nil {
		return err
	}
	if err := writeRootFile(root, top+"/config.inc.php", render.PMAReleaseConfig()); err != nil {
		return err
	}
	if err := root.Rename(top, rel); err != nil {
		return err
	}
	if err := h.run(ctx, restorecon, "-RF", BasePMA+"/"+rel); err != nil {
		return h.applyFailed("labeling phpMyAdmin "+v.String(), err)
	}
	return nil
}

func download(ctx context.Context, h *Host, root *os.Root, url, name string, limit int64) error {
	part := name + ".part"
	f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	err = h.fetch(ctx, url, limit, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(part)
		return err
	}
	return root.Rename(part, name)
}

func unpackPMA(root *os.Root, archive, staging string) error {
	f, err := root.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	dest, err := root.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer dest.Close()
	_, err = transfer.ExtractInto(f, archive, dest, pmaLimits)
	return err
}

func writeRootFile(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// pmaPHP picks the newest installed, unretired PHP version the release supports.
func pmaPHP(ctx context.Context, store *state.Store, release, constraint string) (string, error) {
	v, err := installedPHPFor(ctx, store, constraint)
	if err == nil && v == "" {
		err = api.Errorf(api.CodeConflict, "phpMyAdmin %s needs PHP %s; install a matching version on the PHP page", release, constraint)
	}
	return v, err
}

// installedPHPFor returns the newest installed, unretired PHP version in constraint, or "".
func installedPHPFor(ctx context.Context, store *state.Store, constraint string) (string, error) {
	versions, err := store.ListPHPVersions(ctx)
	if err != nil {
		return "", err
	}
	slices.SortFunc(versions, func(a, b string) int { return comparePHP(b, a) })
	r := pma.Release{PHPVersions: constraint}
	for _, v := range versions {
		if !validate.PHPRetired(v) && r.RunsOn(v) {
			return v, nil
		}
	}
	return "", nil
}

// comparePHP orders versions such as "8.3" and "8.10" by number.
func comparePHP(a, b string) int {
	am, an, _ := strings.Cut(a, ".")
	bm, bn, _ := strings.Cut(b, ".")
	for _, p := range [][2]string{{am, bm}, {an, bn}} {
		x, _ := strconv.Atoi(p[0])
		y, _ := strconv.Atoi(p[1])
		if x != y {
			return x - y
		}
	}
	return 0
}

// preparePMADirs creates the site's writable folders and its cookie secret, and returns the
// site user's UID and GID.
func preparePMADirs(h *Host) (int, int, error) {
	uid, gid, err := h.pmaUser()
	if err != nil {
		return 0, 0, h.applyFailed("looking up "+render.PMAUser, err)
	}
	for _, d := range pmaWritable {
		if err := h.FS.Mkdir(BasePMA, d, 0o700, uid, gid); err != nil {
			return 0, 0, h.applyFailed("creating "+d, err)
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return 0, 0, err
	}
	if _, err := h.FS.CreateFile(BasePMA, pmaSecret, []byte(hex.EncodeToString(key)+"\n"), 0o640, 0, gid); err != nil {
		return 0, 0, h.applyFailed("creating the phpMyAdmin secret", err)
	}
	return uid, gid, nil
}

// enablePMA installs the newest release when none is, then serves the site at the hostname.
// Enabling an enabled site applies it again, which also moves it to a newer PHP version.
func enablePMA(ctx context.Context, store *state.Store, h *Host, args PMAEnableArgs) error {
	hostname, err := validate.Domain(args.Hostname)
	if err != nil {
		return invalidArg(err)
	}
	panelHost, err := validate.Domain(args.PanelHost)
	if err != nil {
		return invalidArg(err)
	}
	if hostname == panelHost || hostname == h.PanelHost {
		return api.Errorf(api.CodeInvalidArgument, "phpMyAdmin needs a hostname of its own, not the panel's")
	}
	if temp, err := store.TempDomain(ctx); err != nil {
		return err
	} else if temp != "" && (hostname == temp || strings.HasSuffix(hostname, "."+temp)) {
		return api.Errorf(api.CodeInvalidArgument, "%s is reserved for temporary names", hostname)
	}
	p, err := store.GetPMA(ctx)
	if err != nil {
		return err
	}
	if p.Enabled && p.Hostname != hostname {
		return api.Errorf(api.CodeConflict, "disable phpMyAdmin before changing its hostname")
	}
	if p.Current == "" {
		if p.Latest == "" {
			if err := checkPMA(ctx, store, h); err != nil {
				return err
			}
			if p, err = store.GetPMA(ctx); err != nil {
				return err
			}
		}
		v, err := pma.ParseVersion(p.Latest)
		if err != nil || !v.Supported() {
			return api.Errorf(api.CodeConflict, "no phpMyAdmin %d release is available", pma.Major)
		}
		if err := installPMARelease(ctx, h, v); err != nil {
			return err
		}
		if err := store.SetPMARelease(ctx, p.Latest, p.LatestPHP, "", ""); err != nil {
			return err
		}
		p.Current, p.CurrentPHP = p.Latest, p.LatestPHP
	}
	php, err := pmaPHP(ctx, store, p.Current, p.CurrentPHP)
	if err != nil {
		return err
	}
	site, err := render.NewPMASite(hostname, panelHost, php)
	if err != nil {
		return invalidArg(err)
	}
	if err := store.SetPMASite(ctx, p.Enabled, hostname, panelHost, p.PHPVersion); errors.Is(err, state.ErrConflict) {
		return api.Errorf(api.CodeConflict, "%s is a domain of a vhost", hostname)
	} else if err != nil {
		return err
	}
	if err := h.FS.ReplaceSymlink(BasePMA, pmaCurrent, pmaReleases+"/"+p.Current); err != nil {
		return h.applyFailed("linking phpMyAdmin "+p.Current, err)
	}
	if err := applyPMASite(ctx, h, site, p.PHPVersion); err != nil {
		return err
	}
	return store.SetPMASite(ctx, true, hostname, panelHost, php)
}

// applyPMASite writes the site's files, checks them, (re)starts its units, and serves it
// through the front Apache. oldPHP is the version the site ran on before, whose FPM unit stops
// when the version changes. A failed step restores the files it wrote.
func applyPMASite(ctx context.Context, h *Host, site render.PMASite, oldPHP string) error {
	uid, gid, err := preparePMADirs(h)
	if err != nil {
		return err
	}
	if err := h.run(ctx, restorecon, "-RF", BasePMA); err != nil {
		return h.applyFailed("labeling "+BasePMA, err)
	}
	files, err := render.PMAFiles(site)
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	fail := func(what string, err error) error {
		undo.run(ctx)
		return h.applyFailed(what, err)
	}
	for _, f := range files {
		change, err := h.Files.Write(f)
		if err != nil {
			return fail("writing "+f.Path, err)
		}
		undo.add(func(context.Context) error { return change.Restore() })
	}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "daemon-reload") })
	if err := h.run(ctx, systemdTmpfiles, "--create", "/etc/tmpfiles.d/paddock-phpmyadmin.conf"); err != nil {
		return fail("creating the FPM socket directory", err)
	}
	fpm, err := h.Platform.PHPFPMBinary(site.PHP().Version())
	if err != nil {
		return err
	}
	// php-fpm -t refuses to test a pool without a user when run as root.
	if err := h.run(ctx, setpriv, "--reuid="+strconv.Itoa(uid), "--regid="+strconv.Itoa(gid), "--clear-groups", "--",
		fpm, "-t", "--fpm-config", "/etc/paddock/fpm/"+render.PMAUser+".conf"); err != nil {
		return fail("checking the phpMyAdmin FPM config", err)
	}
	if err := h.run(ctx, httpd, "-t", "-f", "/etc/paddock/httpd/"+render.PMAUser+".conf"); err != nil {
		return fail("checking the phpMyAdmin backend config", err)
	}
	if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
		return fail("reloading systemd", err)
	}
	if oldPHP != "" && oldPHP != site.PHP().Version() {
		if old, err := render.NewPHP(oldPHP); err == nil {
			if err := stopPMAFPM(ctx, h, old); err != nil {
				return fail("stopping "+render.PMAFPMUnit(old), err)
			}
		}
	}
	for _, unit := range []string{site.FPMUnit(), site.HTTPDUnit()} {
		if err := h.run(ctx, systemctl, "enable", unit); err != nil {
			return fail("enabling "+unit, err)
		}
		if err := h.run(ctx, systemctl, "restart", unit); err != nil {
			return fail("starting "+unit, err)
		}
		if unit == site.FPMUnit() {
			if err := h.waitFor(ctx, render.PMAUser, site.FPMSocketName()); err != nil {
				return fail("starting "+unit, err)
			}
		}
	}
	front, err := render.PMAFront(site)
	if err != nil {
		undo.run(ctx)
		return err
	}
	if err := applyFrontFile(ctx, h, &rollback{h: h}, front); err != nil {
		undo.run(ctx)
		return err
	}
	return nil
}

// stopPMAFPM stops the site's FPM master for one PHP version and removes its drop-in.
func stopPMAFPM(ctx context.Context, h *Host, p render.PHP) error {
	unit := render.PMAFPMUnit(p)
	if err := h.run(ctx, systemctl, "disable", "--now", unit); err != nil {
		return err
	}
	if _, err := h.Files.Remove(render.PMASandboxPath(unit)); err != nil {
		return err
	}
	return h.run(ctx, systemctl, "daemon-reload")
}

// disablePMA stops serving the site and its units and drops every sign-in account; the
// release, its files and the hostname stay, so enabling it again is quick.
func disablePMA(ctx context.Context, store *state.Store, h *Host) error {
	p, err := store.GetPMA(ctx)
	if err != nil {
		return err
	}
	change, err := h.Files.Remove(render.PMAFrontPath)
	if err != nil {
		return h.applyFailed("removing "+render.PMAFrontPath, err)
	}
	if change.Changed() {
		if err := h.run(ctx, apachectl, "configtest"); err != nil {
			return restoreConfig(h, change, "checking the front config", err)
		}
		if err := h.run(ctx, systemctl, "reload", "httpd.service"); err != nil {
			return restoreConfig(h, change, "reloading the front Apache", err)
		}
	}
	units := []string{"paddock-httpd@" + render.PMAUser + ".service"}
	if php, err := render.NewPHP(p.PHPVersion); err == nil {
		units = append(units, render.PMAFPMUnit(php))
	}
	for _, unit := range units {
		if err := h.run(ctx, systemctl, "disable", "--now", unit); err != nil {
			return h.applyFailed("stopping "+unit, err)
		}
	}
	users, err := store.ListPMAUsers(ctx, 0, time.Time{})
	if err != nil {
		return err
	}
	if err := dropPMAUsers(ctx, store, h, users); err != nil {
		return h.applyFailed("dropping phpMyAdmin accounts", err)
	}
	return store.SetPMASite(ctx, false, p.Hostname, p.PanelHost, p.PHPVersion)
}

// updatePMA installs the newest release and switches the site to it, keeping the release it
// replaces for a rollback and removing older ones.
func updatePMA(ctx context.Context, store *state.Store, h *Host) error {
	p, err := store.GetPMA(ctx)
	if err != nil {
		return err
	}
	if p.Current == "" {
		return api.Errorf(api.CodeConflict, "phpMyAdmin is not installed; enable it first")
	}
	if !newerRelease(p.Current, p.Latest) {
		return api.Errorf(api.CodeConflict, "phpMyAdmin %s is the newest release", p.Current)
	}
	v, err := pma.ParseVersion(p.Latest)
	if err != nil {
		return err
	}
	if err := installPMARelease(ctx, h, v); err != nil {
		return err
	}
	if err := switchPMA(ctx, store, h, p, p.Latest, p.LatestPHP); err != nil {
		return err
	}
	if err := store.SetPMARelease(ctx, p.Latest, p.LatestPHP, p.Current, p.CurrentPHP); err != nil {
		return err
	}
	return prunePMAReleases(h, p.Latest, p.Current)
}

// rollbackPMA switches the site back to the release the last update replaced.
func rollbackPMA(ctx context.Context, store *state.Store, h *Host) error {
	p, err := store.GetPMA(ctx)
	if err != nil {
		return err
	}
	if p.Previous == "" {
		return api.Errorf(api.CodeConflict, "there is no earlier phpMyAdmin release to return to")
	}
	if err := switchPMA(ctx, store, h, p, p.Previous, p.PreviousPHP); err != nil {
		return err
	}
	return store.SetPMARelease(ctx, p.Previous, p.PreviousPHP, "", "")
}

// switchPMA points the site at another unpacked release and, while it is enabled, applies the
// site again on a PHP version that release supports. A failure points it back.
func switchPMA(ctx context.Context, store *state.Store, h *Host, p state.PMA, release, constraint string) error {
	var site render.PMASite
	if p.Enabled {
		php, err := pmaPHP(ctx, store, release, constraint)
		if err != nil {
			return err
		}
		if site, err = render.NewPMASite(p.Hostname, p.PanelHost, php); err != nil {
			return err
		}
	}
	if err := h.FS.ReplaceSymlink(BasePMA, pmaCurrent, pmaReleases+"/"+release); err != nil {
		return h.applyFailed("linking phpMyAdmin "+release, err)
	}
	if !p.Enabled {
		return nil
	}
	if err := applyPMASite(ctx, h, site, p.PHPVersion); err != nil {
		if lerr := h.FS.ReplaceSymlink(BasePMA, pmaCurrent, pmaReleases+"/"+p.Current); lerr != nil {
			h.logger().Error("linking the previous phpMyAdmin release failed", "err", lerr)
		}
		return err
	}
	return store.SetPMASite(ctx, true, p.Hostname, p.PanelHost, site.PHP().Version())
}

// prunePMAReleases removes unpacked releases other than keep.
func prunePMAReleases(h *Host, keep ...string) error {
	root, err := h.FS.open(BasePMA)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(pmaReleases)
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, n := range names {
		if slices.Contains(keep, n) {
			continue
		}
		if err := h.FS.RemoveTree(BasePMA, pmaReleases+"/"+n); err != nil {
			return h.applyFailed("removing phpMyAdmin "+n, err)
		}
	}
	return nil
}

// reconcilePMA applies the enabled site again, so a new agent version's templates reach it.
func reconcilePMA(ctx context.Context, store *state.Store, h *Host) error {
	p, err := store.GetPMA(ctx)
	if err != nil || !p.Enabled {
		return err
	}
	site, err := render.NewPMASite(p.Hostname, p.PanelHost, p.PHPVersion)
	if err != nil {
		return err
	}
	return applyPMASite(ctx, h, site, p.PHPVersion)
}
