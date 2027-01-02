package ops

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

// VhostView is how the panel sees a vhost.
type VhostView struct {
	ID         string            `json:"id"`
	OwnerID    int64             `json:"owner_id"`
	PHPVersion string            `json:"php_version"`
	Status     state.VhostStatus `json:"status"`
	// SuspendedBy is "admin" or "owner" while Status is suspended.
	SuspendedBy string    `json:"suspended_by,omitempty"`
	Primary     string    `json:"primary"`
	Aliases     []string  `json:"aliases"`
	CreatedAt   time.Time `json:"created_at"`
	// Redirect is set on a redirect vhost.
	Redirect *RedirectView `json:"redirect,omitempty"`
	// App is set on an app vhost.
	App *AppView `json:"app,omitempty"`
	// Storage is set on a redirect vhost whose private space is on.
	Storage bool `json:"storage,omitempty"`
	// TempName is the temporary name a site is served under instead of its domains.
	TempName string `json:"temp_name,omitempty"`
	// MailEnabled says the site may send mail through the gateway.
	MailEnabled bool `json:"mail_enabled,omitempty"`
	// DirectMailBlocked says the firewall refuses the site's own connections to mail services.
	DirectMailBlocked bool `json:"direct_mail_blocked,omitempty"`
	// ExternalMail says the site may connect to outside mail services itself: neither the
	// server-wide setting nor a block on the site stops it.
	ExternalMail bool `json:"external_mail,omitempty"`
}

// DBServerCheck is what an admin needs to do to the database server: UpgradeNeeded means its
// system tables are older than the server, and mariadb-upgrade must run.
type DBServerCheck struct {
	UpgradeNeeded bool `json:"upgrade_needed"`
}

// DBServerView is the database server's product and version.
type DBServerView struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// VhostDetail adds what the vhost detail page shows.
type VhostDetail struct {
	VhostView
	Cert    CertStatus       `json:"cert"`
	Access  *AccessView      `json:"access,omitempty"`
	PHP     PHPSettingsView  `json:"php"`
	Library VhostLibraryView `json:"library"`
	// HTTPSRedirect says the front sends plain-HTTP visitors to HTTPS.
	HTTPSRedirect bool         `json:"https_redirect"`
	Databases     []string     `json:"databases"`
	DBUsers       []DBUserView `json:"db_users"`
	// SQLSrv says the vhost's PHP version has the SQL Server extensions.
	SQLSrv bool `json:"sqlsrv,omitempty"`
}

// AccessView is a vhost's SFTP account.
type AccessView struct {
	Account string    `json:"account"`
	Keys    []KeyView `json:"keys"`
}

// KeyView is one authorized key.
type KeyView struct {
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	// AddedBy is the collaborator who added the key, or 0.
	AddedBy int64 `json:"added_by,omitempty"`
}

// DBUserView is one extra DB user.
type DBUserView struct {
	Name   string `json:"name"`
	Grants string `json:"grants"`
	// Remote says the user can also sign in from the listen addresses' networks.
	Remote bool `json:"remote,omitempty"`
}

// OwnerView is an owner with limits.
type OwnerView struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	Disabled  bool       `json:"disabled,omitempty"`
	Limits    LimitsView `json:"limits"`
}

// LimitsView mirrors state.Limits for the panel.
type LimitsView struct {
	MaxVhosts          int      `json:"max_vhosts"`
	DiskMB             int      `json:"disk_mb"`
	MaxDatabases       int      `json:"max_databases"`
	MaxDBUsers         int      `json:"max_db_users"`
	MaxAccessAccounts  int      `json:"max_access_accounts"`
	PHPVersions        []string `json:"php_versions"`
	MemoryMaxMB        int      `json:"memory_max_mb"`
	CPUQuotaPct        int      `json:"cpu_quota_pct"`
	TasksMax           int      `json:"tasks_max"`
	PMMaxChildren      int      `json:"pm_max_children"`
	MaxUserConnections int      `json:"max_user_connections"`
	MaxCronJobs        int      `json:"max_cron_jobs"`
	MaxMailPerHour     int      `json:"max_mail_per_hour"`
	MaxMailPerDay      int      `json:"max_mail_per_day"`
	MaxCollaborators   int      `json:"max_collaborators"`
}

// VhostListArgs filter vhost.list; admins may name an owner, owners see their own.
type VhostListArgs struct {
	OwnerID int64 `json:"owner_id,omitempty"`
}

// AuditFilterArgs narrow audit.list and audit.count as state.AuditFilter does.
type AuditFilterArgs struct {
	Query  string `json:"query,omitempty"`
	UserID int64  `json:"user_id,omitempty"`
	Root   bool   `json:"root,omitempty"`
	Result string `json:"result,omitempty"`
}

// maxAuditQuery is the longest audit search text, in bytes.
const maxAuditQuery = 200

func (a AuditFilterArgs) filter() (state.AuditFilter, error) {
	switch {
	case len(a.Query) > maxAuditQuery || !utf8.ValidString(a.Query):
		return state.AuditFilter{}, api.Errorf(api.CodeInvalidArgument, "the search text must be valid UTF-8 of at most %d bytes", maxAuditQuery)
	case a.UserID < 0 || (a.Root && a.UserID != 0):
		return state.AuditFilter{}, api.Errorf(api.CodeInvalidArgument, "choose one user or root")
	case a.Result != "" && a.Result != state.AuditOK && a.Result != state.AuditFailed:
		return state.AuditFilter{}, api.Errorf(api.CodeInvalidArgument, "result must be %s or %s", state.AuditOK, state.AuditFailed)
	}
	f := state.AuditFilter{Text: a.Query, UserID: a.UserID, Root: a.Root, Result: a.Result}
	if lower := strings.ToLower(a.Query); lower != "" {
		if ascii, err := idna.ToASCII(lower); err == nil && ascii != lower {
			f.ASCII = ascii
		}
	}
	return f, nil
}

// AuditListArgs page through the audit entries that match the filter, newest first: entries
// older than Before, if set, skipping Offset of them.
type AuditListArgs struct {
	AuditFilterArgs
	Before int64 `json:"before,omitempty"`
	Offset int   `json:"offset,omitempty"`
	Limit  int   `json:"limit,omitempty"`
}

// AuditCount is the number of audit entries.
type AuditCount struct {
	Total int `json:"total"`
}

// VhostUpdateArgs are the arguments of vhost.update.
type VhostUpdateArgs struct {
	VhostID string   `json:"vhost_id"`
	Aliases []string `json:"aliases"`
}

func limitsView(l state.Limits) LimitsView {
	php := l.PHPVersions
	if php == nil {
		php = []string{}
	}
	return LimitsView{l.MaxVhosts, l.DiskMB, l.MaxDatabases, l.MaxDBUsers, l.MaxAccessAccounts, php,
		l.MemoryMaxMB, l.CPUQuotaPct, l.TasksMax, l.PMMaxChildren, l.MaxUserConnections, l.MaxCronJobs,
		l.MaxMailPerHour, l.MaxMailPerDay, l.MaxCollaborators}
}

func vhostView(ctx context.Context, store *state.Store, sv state.Vhost) (VhostView, error) {
	domains, err := store.Domains(ctx, sv.N)
	if err != nil {
		return VhostView{}, err
	}
	v := VhostView{ID: sv.ID, OwnerID: sv.OwnerID, PHPVersion: sv.PHPVersion, Status: sv.Status, SuspendedBy: sv.SuspendedBy,
		Aliases: []string{}, CreatedAt: sv.CreatedAt, TempName: sv.TempName, MailEnabled: sv.MailEnabled, DirectMailBlocked: sv.DirectMailBlocked}
	if r := sv.Redirect; r != nil {
		v.Redirect = &RedirectView{URL: r.URL, Code: r.Code, KeepPath: r.KeepPath}
		v.Storage = sv.Storage
	} else if sv.IsApp() {
		// The server-wide setting is an SELinux boolean for sites' PHP, which apps run without.
		v.App, v.ExternalMail = appView(sv.App), !sv.DirectMailBlocked
	} else if !sv.DirectMailBlocked {
		if v.ExternalMail, err = store.SitesMailPorts(ctx); err != nil {
			return VhostView{}, err
		}
	}
	for _, d := range domains {
		if d.Primary {
			v.Primary = d.Name
		} else {
			v.Aliases = append(v.Aliases, d.Name)
		}
	}
	return v, nil
}

func registerReads(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.list", Class: agent.ClassOwner, Collab: agent.CollabFiltered, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := args.OwnerID
		if c.Actor.Role == api.RoleOwner {
			owner = c.Actor.OwnerID
		}
		vhosts, err := store.ListVhosts(ctx, owner)
		if err != nil {
			return nil, err
		}
		granted, err := grantFilter(ctx, store, c.Actor)
		if err != nil {
			return nil, err
		}
		out := []VhostView{}
		for _, sv := range vhosts {
			if granted != nil && !granted(sv.N) {
				continue
			}
			v, err := vhostView(ctx, store, sv)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}})

	r.Register(agent.Op{Name: "vhost.get", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadVhost(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		view, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		limits, err := store.GetLimits(ctx, sv.OwnerID)
		if err != nil {
			return nil, err
		}
		d := VhostDetail{VhostView: view, PHP: phpSettingsView(sv, limits), HTTPSRedirect: !sv.AllowHTTP,
			Databases: []string{}, DBUsers: []DBUserView{}}
		sqlsrv, err := store.PHPSQLSrv(ctx)
		if err != nil {
			return nil, err
		}
		d.SQLSrv = sqlsrv[sv.PHPVersion]
		cert, err := store.GetCert(ctx, sv.N)
		if err != nil {
			return nil, err
		}
		d.Cert = CertStatus{Source: cert.Source}
		if d.Library, err = vhostLibraryView(ctx, store, sv); err != nil {
			return nil, err
		}
		if !cert.NotAfter.IsZero() {
			d.Cert.NotAfter = &cert.NotAfter
		}
		if dbs, err := store.ListDatabases(ctx, sv.N); err != nil {
			return nil, err
		} else if dbs != nil {
			d.Databases = dbs
		}
		users, err := store.ListDBUsers(ctx, sv.N)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			d.DBUsers = append(d.DBUsers, DBUserView{Name: u.Name, Grants: u.Grants, Remote: u.Remote})
		}
		acct, err := store.AccessAccountOf(ctx, sv.N)
		switch {
		case err == nil:
			keys, err := store.ListSSHKeys(ctx, acct.Name)
			if err != nil {
				return nil, err
			}
			av := &AccessView{Account: acct.Name, Keys: []KeyView{}}
			for _, k := range keys {
				av.Keys = append(av.Keys, KeyView{Fingerprint: k.Fingerprint, PublicKey: k.PublicKey, AddedBy: k.AddedBy})
			}
			d.Access = av
		case !errors.Is(err, state.ErrNotFound):
			return nil, err
		}
		return d, nil
	}})

	r.Register(agent.Op{Name: "db.server.version", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		v, err := h.db().Version(ctx)
		if err != nil {
			return nil, h.applyFailed("reading the MariaDB version", err)
		}
		return DBServerView{Product: "MariaDB", Version: v}, nil
	}})

	r.Register(agent.Op{Name: "db.server.check", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		needed, err := h.db().UpgradeNeeded(ctx)
		if err != nil {
			return nil, h.applyFailed("checking MariaDB's system tables", err)
		}
		return DBServerCheck{UpgradeNeeded: needed}, nil
	}})

	r.Register(agent.Op{Name: "php.version.list", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		v, err := store.ListPHPVersions(ctx)
		if v == nil {
			v = []string{}
		}
		return v, err
	}})

	r.Register(agent.Op{Name: "owner.get", Class: agent.ClassOwner, Collab: agent.CollabNo, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerIDArgs](c)
		if err != nil {
			return nil, err
		}
		if c.Actor.Role == api.RoleOwner && args.OwnerID != c.Actor.OwnerID {
			return nil, api.Errorf(api.CodeNotFound, "owner %d not found", args.OwnerID)
		}
		return ownerView(ctx, store, args.OwnerID)
	}})

	r.Register(agent.Op{Name: "owner.list", Class: agent.ClassAdmin, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		owners, err := store.ListOwners(ctx)
		if err != nil {
			return nil, err
		}
		out := []OwnerView{}
		for _, o := range owners {
			v, err := ownerView(ctx, store, o.ID)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}})

	r.Register(agent.Op{Name: "audit.count", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[AuditFilterArgs](c)
		if err != nil {
			return nil, err
		}
		f, err := args.filter()
		if err != nil {
			return nil, err
		}
		n, err := store.CountAuditMatching(ctx, f)
		return AuditCount{Total: n}, err
	}})
	r.Register(agent.Op{Name: "audit.list", Class: agent.ClassAdmin, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[AuditListArgs](c)
		if err != nil {
			return nil, err
		}
		limit := args.Limit
		if limit <= 0 || limit > maxEventsPage {
			limit = defaultEventsPg
		}
		if args.Offset < 0 {
			return nil, api.Errorf(api.CodeInvalidArgument, "offset must not be negative")
		}
		f, err := args.filter()
		if err != nil {
			return nil, err
		}
		entries, err := store.FindAudit(ctx, f, args.Before, args.Offset, limit)
		if entries == nil {
			entries = []state.AuditEntry{}
		}
		return entries, err
	}})

	r.Register(agent.Op{Name: "vhost.update", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostUpdateArgs](c)
		if err != nil {
			return nil, err
		}
		return VhostResult{VhostID: args.VhostID}, updateAliases(ctx, store, h, c.Actor, args)
	}})
}

func ownerView(ctx context.Context, store *state.Store, id int64) (OwnerView, error) {
	o, err := store.GetOwner(ctx, id)
	if err != nil {
		return OwnerView{}, err
	}
	l, err := store.GetLimits(ctx, id)
	if err != nil {
		return OwnerView{}, err
	}
	return OwnerView{ID: o.ID, Name: o.Name, CreatedAt: o.CreatedAt, Disabled: o.Disabled, Limits: limitsView(l)}, nil
}

// aliasedVhost renders sv with new aliases; a redirect may not point at any of them.
func aliasedVhost(ctx context.Context, store *state.Store, sv state.Vhost, primary string, aliases []string) (render.Vhost, error) {
	if r := sv.Redirect; r != nil {
		if _, err := checkRedirect(RedirectArgs(*r), append([]string{primary}, aliases...)); err != nil {
			return render.Vhost{}, err
		}
		return render.NewRedirectVhost(sv.N, sv.OwnerID, primary, aliases, r.URL, r.Code, r.KeepPath)
	}
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return render.Vhost{}, err
	}
	v, _, err := renderInputs(sv, primary, aliases, limits)
	return v, err
}

// updateAliases replaces a vhost's alias domains and re-renders its front vhost; mod_md then
// requests a certificate covering the new names.
func updateAliases(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args VhostUpdateArgs) error {
	sv, err := loadVhost(ctx, store, actor, args.VhostID)
	if err != nil {
		return err
	}
	sv, err = lockedVhost(ctx, store, h, sv.N)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended {
		return api.Errorf(api.CodeConflict, "vhost %s is %s", sv.ID, sv.Status)
	}
	old, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	primary, aliases, err := canonicalDomains(old.Primary(), args.Aliases)
	if err != nil {
		return err
	}
	if err := h.notReserved(ctx, store, primary, aliases); err != nil {
		return err
	}
	v, err := aliasedVhost(ctx, store, sv, primary, aliases)
	if err != nil {
		return err
	}
	if err := store.SetAliases(ctx, sv.N, aliases); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return api.Errorf(api.CodeConflict, "a domain is already in use")
		}
		return err
	}
	opts, err := frontOptions(ctx, store, sv.N, sv.Status == state.VhostSuspended)
	if err != nil {
		return err
	}
	undo := &rollback{h: h}
	if err := applyFront(ctx, h, undo, v, opts); err != nil {
		if rerr := store.SetAliases(ctx, sv.N, old.Aliases()); rerr != nil {
			h.logger().Error("restoring aliases failed", "err", rerr)
		}
		return err
	}
	return nil
}
