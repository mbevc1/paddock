package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/platform"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const (
	defaultStatePath = "/var/lib/paddock/agent/state.db"
	usageInterval    = 10 * time.Minute
	certInterval     = time.Minute
)

func runAgent(ctx context.Context, args []string, _, stderr io.Writer) error {
	fs := newFlags("agent", "paddock agent [flags]",
		"Run the root agent on its socket. It makes every change to the host; systemd starts it as paddock-agent.", stderr)
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	statePath := fs.String("state", defaultStatePath, "state database path")
	webUser := fs.String("web-user", "paddock", "user the web process runs as")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %q", fs.Args())
	}
	if os.Geteuid() != 0 {
		return errors.New("the agent must run as root")
	}
	uid, gid, err := lookupUser(*webUser)
	if err != nil {
		return err
	}

	plat, err := detectPlatform()
	if err != nil {
		return err
	}

	log := slog.New(slog.NewJSONHandler(stderr, nil))
	store, err := state.Open(ctx, *statePath)
	if err != nil {
		return err
	}
	defer store.Close()

	gate := &agent.TOTPGate{Store: store}
	srv := &agent.Server{WebUID: uid, Registry: agent.NewRegistry(), Store: store, Gate: gate, Log: log}
	srv.RegisterJobGet()
	ops.RegisterAdmin(srv.Registry, store, gate)
	host := &ops.Host{Run: system.Exec{}, Files: render.Writer{}, FS: &ops.HostFS{}, Platform: plat, Log: log, Version: version}
	if host.PanelHost, err = panelHostFrom(webEnvPath); err != nil {
		log.Warn("the panel's hostname is unknown, so a vhost could take it", "file", webEnvPath, "err", err)
	} else if v, err := store.VhostByDomain(ctx, host.PanelHost); err == nil {
		log.Error("a vhost uses the panel's hostname and is sent its session cookies; remove that domain", "vhost", v.ID, "domain", host.PanelHost)
	}
	if host.MailGID, err = mailGroupID(); err != nil {
		log.Warn("the mail gateway's group is missing, so sites cannot send mail; rerun bootstrap.sh", "group", mailGroup, "err", err)
	}
	srv.AfterChange = host.MailConfigHook(store, log)
	ops.RegisterOwners(srv.Registry, store, host)
	ops.RegisterCollaborators(srv.Registry, store, host)
	ops.RegisterPHP(srv.Registry, store, host)
	ops.RegisterSQLSrv(srv.Registry, store, host)
	ops.RegisterVhosts(srv.Registry, store, host)
	ops.RegisterPMA(srv.Registry, store, host)
	go ops.UsageLoop(ctx, store, host, usageInterval, log)
	go ops.CertLoop(ctx, store, host, certInterval, log)
	go ops.PMACheckLoop(ctx, store, host, ops.PMACheckInterval, log)
	go ops.PMACleanupLoop(ctx, store, host, ops.PMACleanupInterval, log)
	go ops.BackupPlanLoop(ctx, store, host, ops.BackupPlanInterval, log)
	go ops.SlowLogLoop(ctx, host, ops.SlowLogInterval, log)
	go ops.LogRotateLoop(ctx, store, host, ops.LogRotateInterval, log)
	go ops.MailAlertLoop(ctx, store, host, ops.MailAlertInterval, log)
	go ops.MailBlockedLoop(ctx, store, host, ops.MailBlockedInterval, log)
	go ops.MailDirectLoop(ctx, store, host, ops.MailDirectInterval, log)

	l, err := agent.Listen(*socket, gid)
	if err != nil {
		return err
	}
	log.Info("agent listening", "socket", *socket, "version", version)
	go func() {
		ops.RestoreOwnerJails(ctx, store, host, log)
		if err := ops.ReconcileOnVersionChange(ctx, store, host, version); err != nil {
			log.Error("reconciling for a new version failed", "err", err)
		}
		srv.AfterChange(ctx)
	}()
	return srv.Serve(ctx, l)
}

// mailGroup may read the mail gateway's configuration, which holds the relay password.
const mailGroup = "paddock-mail"

func mailGroupID() (int, error) {
	g, err := user.LookupGroup(mailGroup)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

func lookupUser(name string) (uid uint32, gid int, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("look up user %s: %w", name, err)
	}
	uid64, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s: bad UID %q", name, u.Uid)
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s: bad GID %q", name, u.Gid)
	}
	return uint32(uid64), gid, nil
}

func detectPlatform() (platform.Platform, error) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return platform.Platform{}, err
	}
	defer f.Close()
	return platform.Detect(f)
}
