package ops

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailer"
	"github.com/mbevc1/paddock/internal/platform"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/system"
)

// Programs the operations run. Paths are the same on every supported release.
const (
	systemctl       = "/usr/bin/systemctl"
	systemdTmpfiles = "/usr/bin/systemd-tmpfiles"
	setpriv         = "/usr/bin/setpriv"
	tar             = "/usr/bin/tar"
	groupadd        = "/usr/sbin/groupadd"
	groupdel        = "/usr/sbin/groupdel"
	useradd         = "/usr/sbin/useradd"
	userdel         = "/usr/sbin/userdel"
	xfsQuota        = "/usr/sbin/xfs_quota"
	restorecon      = "/usr/sbin/restorecon"
	httpd           = "/usr/sbin/httpd"
	apachectl       = "/usr/sbin/apachectl"
)

// Host bundles what operations need to change the machine.
type Host struct {
	Run      system.Runner
	Files    render.Writer
	FS       *HostFS
	Platform platform.Platform
	// PanelHost is the panel's hostname, which no vhost may use: browsers send its session
	// cookies to any port of it. Empty reserves nothing.
	PanelHost string
	// Log receives command failures in full; callers see a short message.
	Log *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
	// WaitSocket waits for a socket in a vhost's FPM run directory; nil polls the file system.
	WaitSocket func(ctx context.Context, vhostID, socket string) error
	// MDStatus reports mod_md's managed domains; nil reads md-status from the front Apache.
	MDStatus func(ctx context.Context) ([]MDDomain, error)
	// FrontErrorLog is the front Apache's error log; empty means /var/log/httpd/error_log.
	FrontErrorLog string
	// SSHDir holds sshd's host keys; empty means /etc/ssh.
	SSHDir string
	// HTTP fetches phpMyAdmin releases; nil uses a client with a five-minute timeout.
	HTTP *http.Client
	// PMAIndexURL and PMAFilesURL replace phpMyAdmin's release index and download locations.
	PMAIndexURL string
	PMAFilesURL string
	// LookupUser returns a system user's UID and GID; nil reads the user database.
	LookupUser func(name string) (uid, gid int, err error)
	// DiskSpace returns the bytes available to root and the size of the filesystem holding a
	// path; nil asks statfs.
	DiskSpace func(path string) (avail, size uint64, err error)
	// DiskDevice returns the device of the filesystem holding a path; nil asks stat.
	DiskDevice func(path string) (uint64, error)
	// MemTotal returns the server's memory in bytes; nil reads /proc/meminfo.
	MemTotal func() (uint64, error)
	// Proc returns a file under /proc, such as "loadavg"; nil reads it.
	Proc func(name string) ([]byte, error)
	// NumCPU returns the CPUs the agent may use; nil asks the Go runtime.
	NumCPU func() int
	// MailGID is group paddock-mail, which may read the mail gateway's configuration; 0 means
	// the group is missing and no configuration is written.
	MailGID int
	// MailSocket is the mail gateway's socket, which the agent asks for sites' mail logs;
	// empty means mailgw.SocketPath.
	MailSocket string
	// mailMu keeps two writes of the gateway's configuration from interleaving.
	mailMu sync.Mutex
	// Version is the agent's version, recorded in backup manifests.
	Version string
	// Zone is the time zone backup plans' schedules are read in; nil means the server's.
	Zone *time.Location
	// IDMaps makes the ID-mapped mounts of owner jails; nil uses system.IDMapper.
	IDMaps idMapper
	// SendMail delivers a message through an SMTP relay; nil uses mailer.Send.
	SendMail func(ctx context.Context, r mailer.Relay, from string, to []string, msg []byte) error

	// AppStartTimeout is how long an app's program has to listen on its port; 0 means
	// appStartTimeout.
	AppStartTimeout time.Duration

	// mu serializes host changes, so two operations never interleave edits and reloads of
	// shared services such as the front Apache.
	mu sync.Mutex
	// activated holds the renewal each managed domain last had activated; guarded by mu.
	activated map[string]string
	// dumping holds the vhosts with an import or export running; guarded by mu.
	dumping map[string]bool
}

// idMapper makes and removes the mounts of owner jails; tests replace it.
type idMapper interface {
	Mount(ctx context.Context, m system.IDMount) error
	Bind(source, target string) error
	Unmount(target string) error
	Reset() error
}

func (h *Host) idMaps() idMapper {
	if h.IDMaps == nil {
		return system.IDMapper{}
	}
	return h.IDMaps
}

func (h *Host) sendMail(ctx context.Context, r mailer.Relay, from string, to []string, msg []byte) error {
	if h.SendMail == nil {
		return mailer.Send(ctx, r, from, to, msg)
	}
	return h.SendMail(ctx, r, from, to, msg)
}

func (h *Host) now() time.Time {
	if h.Now == nil {
		return time.Now()
	}
	return h.Now()
}

const socketTimeout = 15 * time.Second

// waitSocket waits for the FPM socket of the vhost's PHP version.
func (h *Host) waitSocket(ctx context.Context, v render.Vhost) error {
	return h.waitFor(ctx, v.ID(), v.FPMSocketName())
}

// waitFor waits for socket in the FPM run directory dir.
func (h *Host) waitFor(ctx context.Context, dir, socket string) error {
	if h.WaitSocket != nil {
		return h.WaitSocket(ctx, dir, socket)
	}
	ctx, cancel := context.WithTimeout(ctx, socketTimeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if ok, err := h.FS.Exists(BaseFPMRun, dir+"/"+socket); err != nil || ok {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("FPM socket did not appear")
		case <-tick.C:
		}
	}
}

// exitCode returns the exit code of a command that ran and failed, or -1.
func exitCode(err error) int {
	var exitErr *system.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode
	}
	return -1
}

func (h *Host) logger() *slog.Logger {
	if h.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return h.Log
}

func (h *Host) run(ctx context.Context, argv ...string) error {
	_, err := h.Run.Run(ctx, argv, system.Opts{})
	return err
}

// applyFailed logs a host failure and returns the caller-facing error.
func (h *Host) applyFailed(what string, err error) error {
	h.logger().Error(what+" failed", "err", err)
	var exitErr *system.ExitError
	if errors.As(err, &exitErr) {
		return api.Errorf(api.CodeApplyFailed, "%s failed: %s exited with code %d", what, exitErr.Program, exitErr.ExitCode)
	}
	return api.Errorf(api.CodeApplyFailed, "%s failed", what)
}

// rollback undoes steps in reverse order and logs, rather than returns, undo failures: the
// caller already reports the original error.
type rollback struct {
	h     *Host
	steps []func(context.Context) error
}

func (r *rollback) add(step func(context.Context) error) { r.steps = append(r.steps, step) }

func (r *rollback) run(ctx context.Context) {
	for i := len(r.steps) - 1; i >= 0; i-- {
		if err := r.steps[i](ctx); err != nil {
			r.h.logger().Error("rollback step failed", "err", err)
		}
	}
}
