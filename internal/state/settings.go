package state

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/mbevc1/paddock/internal/validate"
)

// VhostSettings is what a backup or an export records of a vhost (§17.1), as settings.json.
// This package fills what state.db holds; the agent adds what only the host holds: password
// hashes and an uploaded certificate.
type VhostSettings struct {
	N          int                `json:"n"`
	ID         string             `json:"id"`
	Primary    string             `json:"primary"`
	Aliases    []string           `json:"aliases,omitempty"`
	PHPVersion string             `json:"php_version"`
	PHP        SettingsPHP        `json:"php"`
	Cron       []SettingsCron     `json:"cron,omitempty"`
	Access     *SettingsAccess    `json:"access,omitempty"`
	Databases  []string           `json:"databases,omitempty"`
	DBUsers    []SettingsDBUser   `json:"db_users,omitempty"`
	Cert       SettingsCert       `json:"cert"`
	PrimaryDB  *SettingsPrimaryDB `json:"primary_db,omitempty"`
	// ReadsLibrary is the owner account whose library the vhost's PHP read, or empty.
	ReadsLibrary string `json:"reads_library,omitempty"`
	// AllowHTTP says the site answered plain HTTP instead of redirecting to HTTPS.
	AllowHTTP bool `json:"allow_http,omitempty"`
	// App is set on an app vhost.
	App *SettingsApp `json:"app,omitempty"`
}

// SettingsApp is what an app vhost ran. It names the environment settings without their values.
type SettingsApp struct {
	Program  string   `json:"program"`
	Port     int      `json:"port"`
	Args     []string `json:"args,omitempty"`
	EnvNames []string `json:"env_names,omitempty"`
	Networks []string `json:"networks,omitempty"`
}

// LibrarySettings are the settings.json of a library's export: the owner account whose library
// it is, and that owner's name, for messages.
type LibrarySettings struct {
	Library string `json:"library"`
	Owner   string `json:"owner"`
}

// SettingsPHP are a vhost's PHP limits.
type SettingsPHP struct {
	MemoryLimitMB int `json:"memory_limit_mb"`
	UploadMaxMB   int `json:"upload_max_mb"`
	MaxExecutionS int `json:"max_execution_s"`
}

// SettingsCron is one cron job.
type SettingsCron struct {
	Schedule string   `json:"schedule"`
	Script   string   `json:"script"`
	Args     []string `json:"args,omitempty"`
	Enabled  bool     `json:"enabled"`
}

// SettingsAccess is a vhost's SFTP account. The agent sets PasswordHash from /etc/shadow.
type SettingsAccess struct {
	Name         string   `json:"name"`
	Keys         []string `json:"keys,omitempty"`
	PasswordHash string   `json:"password_hash,omitempty"`
}

// SettingsDBUser is an extra DB user. The agent sets PasswordHash from MariaDB.
type SettingsDBUser struct {
	Name         string `json:"name"`
	Grants       string `json:"grants"`
	PasswordHash string `json:"password_hash,omitempty"`
}

// SettingsPrimaryDB is the vhost's primary DB user, named after the vhost; the agent sets it
// from MariaDB.
type SettingsPrimaryDB struct {
	PasswordHash string `json:"password_hash,omitempty"`
}

// SettingsCert is where a vhost's certificate comes from. The agent sets Chain and Key from an
// uploaded certificate's files.
type SettingsCert struct {
	Source CertSource `json:"source"`
	Chain  string     `json:"chain,omitempty"`
	Key    string     `json:"key,omitempty"`
}

// VhostSettings returns what state.db holds of vhost n for its settings.json.
func (s *Store) VhostSettings(ctx context.Context, n int) (VhostSettings, error) {
	v, err := s.GetVhost(ctx, n)
	if err != nil {
		return VhostSettings{}, err
	}
	out := VhostSettings{N: v.N, ID: v.ID, PHPVersion: v.PHPVersion,
		PHP:       SettingsPHP{MemoryLimitMB: v.PHP.MemoryLimitMB, UploadMaxMB: v.PHP.UploadMaxMB, MaxExecutionS: v.PHP.MaxExecutionS},
		AllowHTTP: v.AllowHTTP}
	if a := v.App; a != nil {
		out.App = &SettingsApp{Program: a.Program, Port: a.Port, Args: a.Args, EnvNames: slices.Sorted(maps.Keys(a.Env)), Networks: a.Networks}
	}
	if v.Library {
		if out.ReadsLibrary, _, err = validate.OwnerAccount(v.OwnerID); err != nil {
			return VhostSettings{}, err
		}
	}

	domains, err := s.Domains(ctx, n)
	if err != nil {
		return VhostSettings{}, err
	}
	for _, d := range domains {
		if d.Primary {
			out.Primary = d.Name
		} else {
			out.Aliases = append(out.Aliases, d.Name)
		}
	}

	jobs, err := s.ListCronJobs(ctx, n)
	if err != nil {
		return VhostSettings{}, err
	}
	for _, j := range jobs {
		out.Cron = append(out.Cron, SettingsCron{Schedule: j.Schedule, Script: j.Script, Args: j.Args, Enabled: j.Enabled})
	}

	account, err := s.AccessAccountOf(ctx, n)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return VhostSettings{}, err
	default:
		keys, err := s.ListSSHKeys(ctx, account.Name)
		if err != nil {
			return VhostSettings{}, err
		}
		out.Access = &SettingsAccess{Name: account.Name}
		for _, k := range keys {
			// A collaborator's key belongs to their access on this server, not to the vhost.
			if k.AddedBy == 0 {
				out.Access.Keys = append(out.Access.Keys, k.PublicKey)
			}
		}
	}

	if out.Databases, err = s.ListDatabases(ctx, n); err != nil {
		return VhostSettings{}, err
	}
	users, err := s.ListDBUsers(ctx, n)
	if err != nil {
		return VhostSettings{}, err
	}
	for _, u := range users {
		out.DBUsers = append(out.DBUsers, SettingsDBUser{Name: u.Name, Grants: u.Grants})
	}

	c, err := s.GetCert(ctx, n)
	if err != nil {
		return VhostSettings{}, err
	}
	out.Cert.Source = c.Source
	return out, nil
}
