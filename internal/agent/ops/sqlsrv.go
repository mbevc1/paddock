package ops

import (
	"bytes"
	"context"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/platform"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// SQLSrvArgs are the arguments of php.sqlsrv.set. Turning support on needs AcceptEULA,
// since Microsoft's ODBC driver installs only once its license is accepted.
type SQLSrvArgs struct {
	Enabled    bool `json:"enabled"`
	AcceptEULA bool `json:"accept_eula,omitempty"`
}

// SQLSrvView is SQL Server support as the PHP page shows it.
type SQLSrvView struct {
	Enabled    bool      `json:"enabled"`
	AcceptedBy int64     `json:"accepted_by,omitempty"`
	AcceptedAt time.Time `json:"accepted_at,omitzero"`
	EULA       string    `json:"eula"`
	// Versions tells, for each installed PHP version, whether it has sqlsrv.
	Versions map[string]bool `json:"versions"`
}

// Missing reports whether an installed PHP version lacks sqlsrv.
func (v SQLSrvView) Missing() bool {
	for _, on := range v.Versions {
		if !on {
			return true
		}
	}
	return false
}

// RegisterSQLSrv adds php.sqlsrv.get and php.sqlsrv.set, which turn PHP's SQL Server support
// on or off for every installed PHP version at once.
func RegisterSQLSrv(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "php.sqlsrv.get", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return sqlsrvView(ctx, store)
	}})
	r.Register(agent.Op{Name: "php.sqlsrv.set", Class: agent.ClassAdmin, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[SQLSrvArgs](c)
		if err != nil {
			return nil, err
		}
		if args.Enabled && !args.AcceptEULA {
			return nil, api.Errorf(api.CodeInvalidArgument, "turning SQL Server support on needs Microsoft's ODBC driver license (%s) accepted", platform.ODBCDriverEULA)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if args.Enabled {
			err = enableSQLSrv(ctx, store, h, c.Actor.UserID)
		} else {
			err = disableSQLSrv(ctx, store, h)
		}
		if err != nil {
			return nil, err
		}
		return sqlsrvView(ctx, store)
	}})
}

func sqlsrvView(ctx context.Context, store *state.Store) (SQLSrvView, error) {
	s, err := store.GetSQLSrv(ctx)
	if err != nil {
		return SQLSrvView{}, err
	}
	versions, err := store.PHPSQLSrv(ctx)
	if err != nil {
		return SQLSrvView{}, err
	}
	return SQLSrvView{Enabled: s.Enabled, AcceptedBy: s.AcceptedBy, AcceptedAt: s.AcceptedAt, EULA: platform.ODBCDriverEULA, Versions: versions}, nil
}

// enableSQLSrv adds Microsoft's repository with Paddock's copy of Microsoft's key, installs
// the ODBC driver, and gives every installed PHP version Remi's sqlsrv package. Running it
// again installs whatever is missing. A failure before the driver is in removes the
// repository again.
func enableSQLSrv(ctx context.Context, store *state.Store, h *Host, adminID int64) error {
	undo := &rollback{h: h}
	fail := func(what string, err error) error {
		undo.run(ctx)
		return h.applyFailed(what, err)
	}
	for _, f := range []render.File{
		{Path: platform.MicrosoftKeyFile, Data: platform.MicrosoftKey, Mode: 0o644},
		{Path: platform.MicrosoftRepoFile, Data: h.Platform.MicrosoftRepo(), Mode: 0o644},
	} {
		change, err := h.Files.Write(f)
		if err != nil {
			return fail("writing "+f.Path, err)
		}
		undo.add(func(context.Context) error { return change.Restore() })
	}
	if err := h.run(ctx, "/usr/bin/rpm", "--import", platform.MicrosoftKeyFile); err != nil {
		return fail("importing Microsoft's signing key", err)
	}
	driver := []string{platform.ODBCDriverPackage}
	if err := h.run(ctx, h.Platform.InstalledArgv(driver)...); err != nil {
		// The driver's own install script refuses to run without this.
		if _, err := h.Run.Run(ctx, h.Platform.InstallArgv(driver), system.Opts{Env: []string{"ACCEPT_EULA=Y"}}); err != nil {
			return fail("installing "+platform.ODBCDriverPackage, err)
		}
	}
	if err := store.EnableSQLSrv(ctx, adminID); err != nil {
		return err
	}
	versions, err := store.ListPHPVersions(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, v := range versions {
		if err := addSQLSrv(ctx, store, h, v); err != nil && failed == nil {
			failed = err
		}
	}
	return failed
}

// addSQLSrv installs Remi's sqlsrv package for a PHP version when Remi has one, records the
// outcome, and reloads the version's FPM masters so its vhosts load the extension.
func addSQLSrv(ctx context.Context, store *state.Store, h *Host, version string) error {
	pkg, err := h.Platform.SQLSrvPackage(version)
	if err != nil {
		return err
	}
	if err := h.run(ctx, h.Platform.InstalledArgv([]string{pkg})...); err == nil {
		return store.SetPHPSQLSrv(ctx, version, true)
	}
	res, err := h.Run.Run(ctx, h.Platform.AvailableArgv(pkg), system.Opts{})
	if err != nil {
		return h.applyFailed("looking for "+pkg, err)
	}
	if len(bytes.TrimSpace(res.Stdout)) == 0 {
		h.logger().Warn("no sqlsrv package for this PHP version", "version", version, "package", pkg)
		return store.SetPHPSQLSrv(ctx, version, false)
	}
	if err := h.run(ctx, h.Platform.InstallArgv([]string{pkg})...); err != nil {
		return h.applyFailed("installing "+pkg, err)
	}
	if err := store.SetPHPSQLSrv(ctx, version, true); err != nil {
		return err
	}
	p, err := render.NewPHP(version)
	if err != nil {
		return err
	}
	return reloadPHPMasters(ctx, store, h, p)
}

// disableSQLSrv removes the sqlsrv package from every PHP version, then the driver and
// Microsoft's repository. Microsoft's key stays in rpm's keyring, where other packages may
// rely on it.
func disableSQLSrv(ctx context.Context, store *state.Store, h *Host) error {
	versions, err := store.ListPHPVersions(ctx)
	if err != nil {
		return err
	}
	for _, v := range versions {
		pkg, err := h.Platform.SQLSrvPackage(v)
		if err != nil {
			return err
		}
		if err := h.run(ctx, h.Platform.InstalledArgv([]string{pkg})...); err == nil {
			if err := h.run(ctx, h.Platform.RemoveArgv([]string{pkg})...); err != nil {
				return h.applyFailed("removing "+pkg, err)
			}
			p, err := render.NewPHP(v)
			if err != nil {
				return err
			}
			if err := reloadPHPMasters(ctx, store, h, p); err != nil {
				return err
			}
		}
		if err := store.SetPHPSQLSrv(ctx, v, false); err != nil {
			return err
		}
	}
	driver := []string{platform.ODBCDriverPackage}
	if err := h.run(ctx, h.Platform.InstalledArgv(driver)...); err == nil {
		if err := h.run(ctx, h.Platform.RemoveArgv(driver)...); err != nil {
			return h.applyFailed("removing "+platform.ODBCDriverPackage, err)
		}
	}
	for _, f := range []string{platform.MicrosoftRepoFile, platform.MicrosoftKeyFile} {
		if _, err := h.Files.Remove(f); err != nil {
			return h.applyFailed("removing "+f, err)
		}
	}
	return store.DisableSQLSrv(ctx)
}
