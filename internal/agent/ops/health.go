package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// UnitState is a systemd unit's state on the status page.
type UnitState string

// Unit states reported by server.health.
const (
	UnitActive   UnitState = "active"
	UnitInactive UnitState = "inactive"
	UnitUnknown  UnitState = "unknown"
)

// VhostHealth is one vhost's certificate and service state. Backend and FPM are empty for a
// vhost that is not active, whose units are expected to be stopped.
type VhostHealth struct {
	ID         string            `json:"id"`
	OwnerID    int64             `json:"owner_id"`
	Primary    string            `json:"primary"`
	PHPVersion string            `json:"php_version"`
	Status     state.VhostStatus `json:"status"`
	Cert       CertStatus        `json:"cert"`
	Backend    UnitState         `json:"backend,omitempty"`
	FPM        UnitState         `json:"fpm,omitempty"`
	// Redirect marks a redirect vhost, which has no units.
	Redirect bool `json:"redirect,omitempty"`
	// App marks an app vhost, and Program is its program's unit once it has been started.
	App     bool      `json:"app,omitempty"`
	Program UnitState `json:"program,omitempty"`
	// TempName is the temporary name the vhost is served at in place of its domains, if any.
	TempName string `json:"temp_name,omitempty"`
	// MailEnabled says the site may send mail through the gateway.
	MailEnabled bool `json:"mail_enabled,omitempty"`
	// ExternalMail says the site may connect to outside mail services itself.
	ExternalMail bool `json:"external_mail,omitempty"`
}

// VhostCert is one vhost's certificate as the vhost lists show it, without mod_md's log.
type VhostCert struct {
	VhostID string     `json:"vhost_id"`
	Cert    CertStatus `json:"cert"`
}

// What a disk holds, as server.disks names it.
const (
	DiskVhosts    = "vhosts"
	DiskDatabases = "databases"
	DiskBackups   = "backups"
)

// DiskView is one filesystem: what of Paddock's it holds, the bytes available to root and its
// size.
type DiskView struct {
	Holds []string `json:"holds"`
	Avail uint64   `json:"avail"`
	Size  uint64   `json:"size"`
}

func registerHealth(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "server.health", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return serverHealth(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "server.disks", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return serverDisks(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "agent.version", Class: agent.ClassRoot, Handler: func(context.Context, *agent.Call) (any, error) {
		return api.CurrentBuild(h.Version), nil
	}})
	r.Register(agent.Op{Name: "server.load", Class: agent.ClassAdmin, Handler: func(context.Context, *agent.Call) (any, error) {
		return serverLoad(h)
	}})
	// Owners see their own vhosts; admins any owner's, or every owner's with none named.
	r.Register(agent.Op{Name: "cert.summary", Class: agent.ClassOwner, Collab: agent.CollabFiltered, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := args.OwnerID
		if c.Actor.Role == api.RoleOwner {
			owner = c.Actor.OwnerID
		}
		granted, err := grantedIDs(ctx, store, c.Actor)
		if err != nil {
			return nil, err
		}
		certs, err := certSummary(ctx, store, h, owner)
		if err != nil || granted == nil {
			return certs, err
		}
		out := []VhostCert{}
		for _, vc := range certs {
			if granted(vc.VhostID) {
				out = append(out, vc)
			}
		}
		return out, nil
	}})
}

func certSummary(ctx context.Context, store *state.Store, h *Host, owner int64) ([]VhostCert, error) {
	vhosts, err := store.ListVhosts(ctx, owner)
	if err != nil {
		return nil, err
	}
	certs := h.certLookup(ctx, store)
	out := make([]VhostCert, 0, len(vhosts))
	for _, sv := range vhosts {
		view, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		c, err := certs.status(ctx, store, sv, view.Primary)
		if err != nil {
			return nil, err
		}
		out = append(out, VhostCert{VhostID: sv.ID, Cert: c})
	}
	return out, nil
}

// certLookup holds mod_md's status, read once for the certificates of several vhosts.
type certLookup struct {
	byName map[string]MDDomain
	err    error
}

func (h *Host) certLookup(ctx context.Context, store *state.Store) certLookup {
	md, err := certDomains(ctx, store, h)
	if err != nil {
		h.logger().Warn("reading md-status failed", "err", err)
	}
	l := certLookup{byName: make(map[string]MDDomain, len(md)), err: err}
	for _, d := range md {
		l.byName[d.Name] = d
	}
	return l
}

// status is the certificate of sv, whose primary domain is primary.
// certName is mod_md's name for a vhost's certificate: its temporary name while one is set,
// else its primary domain.
func certName(sv state.Vhost, primary string) string {
	if sv.TempName != "" {
		return sv.TempName
	}
	return primary
}

func (l certLookup) status(ctx context.Context, store *state.Store, sv state.Vhost, primary string) (CertStatus, error) {
	c, err := store.GetCert(ctx, sv.N)
	if err != nil {
		return CertStatus{}, err
	}
	out := CertStatus{Source: c.Source}
	if !c.NotAfter.IsZero() {
		out.NotAfter = &c.NotAfter
	}
	if c.Source == state.CertACME {
		if l.err != nil {
			out.Error = "certificate status unavailable"
		} else if d, ok := l.byName[certName(sv, primary)]; ok {
			out.State, out.Error = d.State, d.Error
			if !d.NotAfter.IsZero() {
				out.NotAfter = &d.NotAfter
			}
		}
	}
	return out, nil
}

func serverHealth(ctx context.Context, store *state.Store, h *Host) ([]VhostHealth, error) {
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return nil, err
	}
	certs := h.certLookup(ctx, store)
	out := make([]VhostHealth, 0, len(vhosts))
	for _, sv := range vhosts {
		view, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		vh := VhostHealth{ID: sv.ID, OwnerID: sv.OwnerID, Primary: view.Primary, PHPVersion: sv.PHPVersion, Status: sv.Status,
			Redirect: sv.IsRedirect(), App: sv.IsApp(), TempName: sv.TempName, MailEnabled: sv.MailEnabled, ExternalMail: view.ExternalMail}
		if vh.Cert, err = certs.status(ctx, store, sv, view.Primary); err != nil {
			return nil, err
		}
		if sv.Status == state.VhostActive && !sv.IsRedirect() {
			v, err := renderedVhost(ctx, store, sv)
			if err != nil {
				return nil, err
			}
			if sv.IsApp() {
				if sv.App.Started {
					vh.Program = h.unitState(ctx, v.AppUnit())
				}
				out = append(out, vh)
				continue
			}
			vh.Backend = h.unitState(ctx, v.HTTPDUnit())
			vh.FPM = h.unitState(ctx, v.FPMUnit())
		}
		out = append(out, vh)
	}
	return out, nil
}

func (h *Host) unitState(ctx context.Context, unit string) UnitState {
	err := h.run(ctx, systemctl, "is-active", "--quiet", unit)
	switch {
	case err == nil:
		return UnitActive
	case exitCode(err) == systemctlNotActive:
		return UnitInactive
	default:
		h.logger().Warn("checking a unit failed", "unit", unit, "err", err)
		return UnitUnknown
	}
}

// serverDisks reports the filesystems holding the vhosts' files, MariaDB's data directory and
// the backup location, once each: paths on one filesystem share its entry. A path whose space
// cannot be read is left out.
func serverDisks(ctx context.Context, store *state.Store, h *Host) ([]DiskView, error) {
	settings, err := store.GetBackupSettings(ctx)
	if err != nil {
		return nil, err
	}
	out := []DiskView{}
	seen := map[uint64]int{}
	for _, d := range []struct{ holds, path string }{
		{DiskDatabases, defaultDataDir}, {DiskVhosts, BaseWWW}, {DiskBackups, settings.Location},
	} {
		if d.path == "" {
			continue
		}
		dev, avail, size, ok := h.diskNear(d.path)
		if !ok {
			h.logger().Warn("reading disk space failed", "path", d.path)
			continue
		}
		if i, ok := seen[dev]; ok {
			out[i].Holds = append(out[i].Holds, d.holds)
			continue
		}
		seen[dev] = len(out)
		out = append(out, DiskView{Holds: []string{d.holds}, Avail: avail, Size: size})
	}
	return out, nil
}

// Contents names what the disk holds, such as "vhost files and databases".
func (d DiskView) Contents() string {
	names := make([]string, 0, len(d.Holds))
	for _, h := range d.Holds {
		names = append(names, diskHolds[h])
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// UsedPercent returns the share of the disk in use, rounded down.
func (d DiskView) UsedPercent() int {
	if d.Size == 0 || d.Avail > d.Size {
		return 0
	}
	return int(float64(d.Size-d.Avail) / float64(d.Size) * 100)
}

// LoadView is the server's load averages over 1, 5 and 15 minutes and its memory in bytes.
type LoadView struct {
	Load         [3]float64 `json:"load"`
	CPUs         int        `json:"cpus"`
	MemTotal     uint64     `json:"mem_total"`
	MemAvailable uint64     `json:"mem_available"`
}

func serverLoad(h *Host) (LoadView, error) {
	v := LoadView{CPUs: runtime.NumCPU()}
	if h.NumCPU != nil {
		v.CPUs = h.NumCPU()
	}
	data, err := h.proc("loadavg")
	if err != nil {
		return LoadView{}, h.applyFailed("reading the load average", err)
	}
	f := strings.Fields(string(data))
	if len(f) < 3 {
		return LoadView{}, h.applyFailed("reading the load average", fmt.Errorf("/proc/loadavg reads %q", data))
	}
	for i := range v.Load {
		if v.Load[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return LoadView{}, h.applyFailed("reading the load average", err)
		}
	}
	data, err = h.proc("meminfo")
	if err != nil {
		return LoadView{}, h.applyFailed("reading the server's memory", err)
	}
	mem := meminfo(data)
	var ok [2]bool
	v.MemTotal, ok[0] = mem["MemTotal"]
	v.MemAvailable, ok[1] = mem["MemAvailable"]
	if !ok[0] || !ok[1] {
		return LoadView{}, h.applyFailed("reading the server's memory", errors.New("/proc/meminfo lacks MemTotal or MemAvailable"))
	}
	return v, nil
}

func (h *Host) proc(name string) ([]byte, error) {
	if h.Proc != nil {
		return h.Proc(name)
	}
	return os.ReadFile("/proc/" + name) // #nosec G304 -- callers pass a fixed name.
}

// meminfo reads /proc/meminfo's "Name: value kB" lines into bytes.
func meminfo(data []byte) map[string]uint64 {
	out := map[string]uint64{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}
		if kb, err := strconv.ParseUint(f[1], 10, 64); err == nil {
			out[strings.TrimSuffix(f[0], ":")] = kb << 10
		}
	}
	return out
}

var diskHolds = map[string]string{DiskVhosts: "vhost files", DiskDatabases: "databases", DiskBackups: "backups"}

// diskNear returns the device and space of the filesystem holding p, or its nearest existing
// parent; ok is false when none can be read.
func (h *Host) diskNear(p string) (dev, avail, size uint64, ok bool) {
	for {
		if a, s, err := h.diskSpace(p); err == nil {
			if d, err := h.diskDevice(p); err == nil {
				return d, a, s, true
			}
		}
		if p == "/" || p == "." {
			return 0, 0, 0, false
		}
		p = path.Dir(p)
	}
}

func (h *Host) diskDevice(p string) (uint64, error) {
	if h.DiskDevice != nil {
		return h.DiskDevice(p)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return 0, err
	}
	return st.Dev, nil
}
