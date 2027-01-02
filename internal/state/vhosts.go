package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mbevc1/paddock/internal/validate"
)

// UIDBase is added to the vhost number to give its UID and GID.
const UIDBase = validate.VhostUIDBase

// VhostStatus is a vhost's lifecycle state.
type VhostStatus string

// Vhost statuses.
const (
	VhostCreating  VhostStatus = "creating"
	VhostActive    VhostStatus = "active"
	VhostSuspended VhostStatus = "suspended"
	VhostDeleting  VhostStatus = "deleting"
	VhostFailed    VhostStatus = "failed"
)

// ErrVhostNumbersExhausted reports that all 65535 vhost numbers have been used.
var ErrVhostNumbersExhausted = errors.New("vhost numbers exhausted")

// ErrVhostNumberTaken reports an import of a vhost whose number this server already uses.
var ErrVhostNumberTaken = errors.New("vhost number taken")

// Vhost is one isolated site, redirect or app.
type Vhost struct {
	N          int
	ID         string
	OwnerID    int64
	UID        int
	PHPVersion string
	Status     VhostStatus
	CreatedAt  time.Time
	PHP        PHPSettings
	// SuspendedBy is SuspendedByAdmin or SuspendedByOwner while Status is suspended, else "".
	SuspendedBy string
	// Library says whether the vhost's PHP reads its owner's library.
	Library bool
	// AllowHTTP says whether the site answers plain HTTP instead of redirecting to HTTPS.
	AllowHTTP bool
	// Redirect is set on a redirect vhost, which has no PHP or databases, and no files or Linux
	// user unless Storage is set.
	Redirect *Redirect
	// Storage gives a redirect vhost its private file space: a Linux user, a private/ folder
	// and an SFTP jail, with nothing served.
	Storage bool
	// App is set on an app vhost, which runs a program of its own and has no PHP or databases.
	// Its files are a private/ folder, as a redirect's private space is.
	App *App
	// TempName is a site's or app's temporary name under the server's temporary domain, which
	// the front serves instead of the vhost's domains while it is set.
	TempName string
	// MailEnabled lets a site send mail through the gateway; only an admin turns it on.
	MailEnabled bool
	// DirectMailBlocked has the firewall refuse a site's own connections to mail services.
	DirectMailBlocked bool
}

// Redirect is where a redirect vhost sends its visitors.
type Redirect struct {
	URL  string
	Code int
	// KeepPath appends the requested path to URL; otherwise every request goes to URL itself.
	KeepPath bool
}

// IsRedirect reports a redirect vhost.
func (v Vhost) IsRedirect() bool { return v.Redirect != nil }

// IsApp reports an app vhost.
func (v Vhost) IsApp() bool { return v.App != nil }

// IsSite reports a vhost that hosts a PHP site, with public files, databases and cron jobs.
func (v Vhost) IsSite() bool { return v.Redirect == nil && v.App == nil }

// HasFiles reports a vhost with a Linux user and files: a site, an app, or a redirect with its
// private file space.
func (v Vhost) HasFiles() bool { return v.Redirect == nil || v.Storage }

// Who suspended a vhost.
const (
	SuspendedByAdmin = "admin"
	SuspendedByOwner = "owner"
)

// PHPSettings are the PHP limits a vhost's FPM pool sets.
type PHPSettings struct {
	MemoryLimitMB int
	UploadMaxMB   int
	MaxExecutionS int
}

// DefaultPHPSettings returns PHP's own defaults, which new vhosts start with.
func DefaultPHPSettings() PHPSettings {
	return PHPSettings{MemoryLimitMB: 128, UploadMaxMB: 2, MaxExecutionS: 30}
}

// Domain is a host name served by a vhost.
type Domain struct {
	Name    string
	Primary bool
}

// CreateVhost allocates the next vhost number, never reusing one, and records the vhost in
// status "creating" with its primary domain and aliases. It fails with *LimitError when the
// owner is at max_vhosts.
func (s *Store) CreateVhost(ctx context.Context, ownerID int64, php, primary string, aliases []string) (Vhost, error) {
	return s.insertVhost(ctx, 0, ownerID, php, nil, nil, primary, aliases)
}

// CreateRedirectVhost records a redirect vhost as CreateVhost records a site.
func (s *Store) CreateRedirectVhost(ctx context.Context, ownerID int64, r Redirect, primary string, aliases []string) (Vhost, error) {
	return s.insertVhost(ctx, 0, ownerID, "", &r, nil, primary, aliases)
}

// ImportVhost records an imported vhost as CreateVhost does, but under the number n it had on
// its old server. It fails with ErrVhostNumberTaken when a vhost here has that number.
func (s *Store) ImportVhost(ctx context.Context, n int, ownerID int64, php, primary string, aliases []string) (Vhost, error) {
	if _, err := validate.VhostNumber(n); err != nil {
		return Vhost{}, err
	}
	return s.insertVhost(ctx, n, ownerID, php, nil, nil, primary, aliases)
}

// insertVhost records a site, a redirect vhost when r is set, or an app vhost when a is set, under
// number n, or the next unused one when n is 0.
func (s *Store) insertVhost(ctx context.Context, n int, ownerID int64, php string, r *Redirect, a *App, primary string, aliases []string) (Vhost, error) {
	var v Vhost
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkQuota(ctx, tx, ownerID, ResourceVhosts); err != nil {
			return err
		}
		if err := checkDiskLimit(ctx, tx, ownerID); err != nil {
			return err
		}
		if n == 0 {
			var seq sql.NullInt64
			err := tx.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name = 'vhosts'`).Scan(&seq)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			n = int(seq.Int64) + 1
		} else {
			var taken int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vhosts WHERE n = ?`, n).Scan(&taken); err != nil {
				return err
			}
			if taken > 0 {
				return ErrVhostNumberTaken
			}
		}
		id, err := validate.VhostNumber(n)
		if err != nil {
			return ErrVhostNumbersExhausted
		}
		now := s.timestamp()
		switch {
		case a != nil:
			_, err = tx.ExecContext(ctx, `INSERT INTO vhosts (n, id, owner_id, uid, status, created_at, kind)
				VALUES (?, ?, ?, ?, ?, ?, 'app')`, n, id, ownerID, UIDBase+n, VhostCreating, now)
		case r == nil:
			_, err = tx.ExecContext(ctx, `INSERT INTO vhosts (n, id, owner_id, uid, php_version, status, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, n, id, ownerID, UIDBase+n, php, VhostCreating, now)
		default:
			_, err = tx.ExecContext(ctx, `INSERT INTO vhosts (n, id, owner_id, uid, status, created_at, kind,
				redirect_url, redirect_code, redirect_keep_path) VALUES (?, ?, ?, ?, ?, ?, 'redirect', ?, ?, ?)`,
				n, id, ownerID, UIDBase+n, VhostCreating, now, r.URL, r.Code, r.KeepPath)
		}
		if isConstraint(err) && r != nil {
			return fmt.Errorf("%w: unknown owner %d or bad redirect", ErrConflict, ownerID)
		}
		if isConstraint(err) {
			return fmt.Errorf("%w: unknown owner %d or PHP version %s", ErrConflict, ownerID, php)
		}
		if err != nil {
			return err
		}
		if a != nil {
			if err := insertApp(ctx, tx, n, *a); err != nil {
				return err
			}
		}
		if err := insertDomains(ctx, tx, n, primary, aliases); err != nil {
			return err
		}
		created, err := parseTime(now)
		v = Vhost{N: n, ID: id, OwnerID: ownerID, UID: UIDBase + n, PHPVersion: php, Status: VhostCreating, CreatedAt: created,
			PHP: DefaultPHPSettings(), Redirect: r, App: a}
		return err
	})
	return v, err
}

func insertDomains(ctx context.Context, tx *sql.Tx, n int, primary string, aliases []string) error {
	add := func(name string, isPrimary bool) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains (name, vhost_n, is_primary) VALUES (?, ?, ?)`, name, n, isPrimary)
		if isConstraint(err) {
			return fmt.Errorf("%w: domain %s is already in use", ErrConflict, name)
		}
		return err
	}
	if err := add(primary, true); err != nil {
		return err
	}
	for _, a := range aliases {
		if err := add(a, false); err != nil {
			return err
		}
	}
	return nil
}

// SetAliases replaces a vhost's alias domains, keeping its primary domain.
func (s *Store) SetAliases(ctx context.Context, n int, aliases []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE vhost_n = ? AND is_primary = 0`, n); err != nil {
			return err
		}
		for _, a := range aliases {
			_, err := tx.ExecContext(ctx, `INSERT INTO domains (name, vhost_n, is_primary) VALUES (?, ?, 0)`, a, n)
			if isConstraint(err) {
				return fmt.Errorf("%w: domain %s is already in use", ErrConflict, a)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// Domains returns a vhost's domains, primary first.
func (s *Store) Domains(ctx context.Context, n int) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, is_primary FROM domains WHERE vhost_n = ?
		ORDER BY is_primary DESC, name`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.Name, &d.Primary); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

const vhostColumns = `n, id, owner_id, uid, php_version, status, created_at, php_memory_mb, php_upload_mb, php_exec_s,
	suspended_by, library, kind, redirect_url, redirect_code, redirect_keep_path, allow_http, storage, temp_name, mail_enabled,
	direct_mail_blocked, program, port, args, env, networks, started`

// vhostTables joins each vhost to its app settings, which only app vhosts have.
const vhostTables = `vhosts LEFT JOIN vhost_apps ON vhost_n = n`

func scanVhost(row interface{ Scan(...any) error }) (Vhost, error) {
	var v Vhost
	var created, kind string
	var php, suspendedBy, redirectURL, tempName sql.NullString
	var redirectCode sql.NullInt64
	var keepPath bool
	var app appColumns
	if err := row.Scan(&v.N, &v.ID, &v.OwnerID, &v.UID, &php, &v.Status, &created,
		&v.PHP.MemoryLimitMB, &v.PHP.UploadMaxMB, &v.PHP.MaxExecutionS, &suspendedBy, &v.Library,
		&kind, &redirectURL, &redirectCode, &keepPath, &v.AllowHTTP, &v.Storage, &tempName, &v.MailEnabled,
		&v.DirectMailBlocked, &app.program, &app.port, &app.args, &app.env, &app.networks, &app.started); err != nil {
		return Vhost{}, err
	}
	v.PHPVersion, v.SuspendedBy, v.TempName = php.String, suspendedBy.String, tempName.String
	if kind == "redirect" {
		v.Redirect = &Redirect{URL: redirectURL.String, Code: int(redirectCode.Int64), KeepPath: keepPath}
	}
	var err error
	if kind == "app" {
		if v.App, err = app.app(); err != nil {
			return Vhost{}, fmt.Errorf("vhost %d: %w", v.N, err)
		}
	}
	v.CreatedAt, err = parseTime(created)
	return v, err
}

// GetVhost returns a vhost by number.
func (s *Store) GetVhost(ctx context.Context, n int) (Vhost, error) {
	v, err := scanVhost(s.db.QueryRowContext(ctx, `SELECT `+vhostColumns+` FROM `+vhostTables+` WHERE n = ?`, n))
	if errors.Is(err, sql.ErrNoRows) {
		return Vhost{}, fmt.Errorf("%w: vhost %d", ErrNotFound, n)
	}
	return v, err
}

// ListVhosts returns vhosts by number; ownerID 0 lists every owner's.
func (s *Store) ListVhosts(ctx context.Context, ownerID int64) ([]Vhost, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+vhostColumns+` FROM `+vhostTables+`
		WHERE ? = 0 OR owner_id = ? ORDER BY n`, ownerID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Vhost
	for rows.Next() {
		v, err := scanVhost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CountVhosts returns how many vhosts an owner has, in any status.
func (s *Store) CountVhosts(ctx context.Context, ownerID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM vhosts WHERE owner_id = ?`, ownerID).Scan(&n)
	return n, err
}

// CountVhostsUsingPHP returns how many vhosts run a PHP version.
func (s *Store) CountVhostsUsingPHP(ctx context.Context, version string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM vhosts WHERE php_version = ?`, version).Scan(&n)
	return n, err
}

// SetVhostStatus records a lifecycle change.
func (s *Store) SetVhostStatus(ctx context.Context, n int, status VhostStatus) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET status = ? WHERE n = ?`, status, n)
	if isConstraint(err) {
		return fmt.Errorf("%w: status %q", ErrConflict, status)
	}
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}

// SetVhostPHP records a vhost's PHP version.
func (s *Store) SetVhostPHP(ctx context.Context, n int, php string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET php_version = ? WHERE n = ?`, php, n)
	if isConstraint(err) {
		return fmt.Errorf("%w: PHP %s is not installed", ErrConflict, php)
	}
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}

// SetVhostSuspension marks a vhost suspended by SuspendedByAdmin or SuspendedByOwner, or
// active again when by is empty.
func (s *Store) SetVhostSuspension(ctx context.Context, n int, by string) error {
	status, who := VhostSuspended, sql.NullString{String: by, Valid: true}
	switch by {
	case SuspendedByAdmin, SuspendedByOwner:
	case "":
		status, who = VhostActive, sql.NullString{}
	default:
		return fmt.Errorf("%w: suspended by %q", ErrConflict, by)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET status = ?, suspended_by = ? WHERE n = ?`, status, who, n)
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}

// SetVhostPHPSettings replaces a vhost's PHP limits.
func (s *Store) SetVhostPHPSettings(ctx context.Context, n int, p PHPSettings) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET php_memory_mb = ?, php_upload_mb = ?, php_exec_s = ? WHERE n = ?`,
		p.MemoryLimitMB, p.UploadMaxMB, p.MaxExecutionS, n)
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}

// SetVhostLibrary records whether the vhost's PHP reads its owner's library.
func (s *Store) SetVhostLibrary(ctx context.Context, n int, on bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET library = ? WHERE n = ?`, on, n)
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}

// SetVhostAllowHTTP records whether a site or app answers plain HTTP instead of redirecting to HTTPS.
func (s *Store) SetVhostAllowHTTP(ctx context.Context, n int, on bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET allow_http = ? WHERE n = ? AND kind <> 'redirect'`, on, n)
	return affectedOne(res, err, fmt.Sprintf("site %d", n))
}

// SetVhostMail records whether a site may send mail through the gateway.
func (s *Store) SetVhostMail(ctx context.Context, n int, on bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET mail_enabled = ? WHERE n = ? AND kind = 'site'`, on, n)
	return affectedOne(res, err, fmt.Sprintf("site %d", n))
}

// SetVhostDirectMailBlocked records whether the firewall refuses a site's or app's own connections to
// mail services.
func (s *Store) SetVhostDirectMailBlocked(ctx context.Context, n int, on bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET direct_mail_blocked = ? WHERE n = ? AND kind <> 'redirect'`, on, n)
	return affectedOne(res, err, fmt.Sprintf("site %d", n))
}

// DirectMailBlockedVhosts returns the numbers of the sites whose direct mail is blocked, in order.
func (s *Store) DirectMailBlockedVhosts(ctx context.Context) ([]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT n FROM vhosts WHERE direct_mail_blocked = 1 ORDER BY n`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SetVhostTempName sets a site's or app's temporary name, or clears it when name is empty. A name
// another vhost has is ErrConflict.
func (s *Store) SetVhostTempName(ctx context.Context, n int, name string) error {
	var v any
	if name != "" {
		v = name
	}
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET temp_name = ? WHERE n = ? AND kind <> 'redirect'`, v, n)
	if isConstraint(err) {
		return fmt.Errorf("%w: temporary name %s is taken", ErrConflict, name)
	}
	return affectedOne(res, err, fmt.Sprintf("site %d", n))
}

// TempDomain returns the domain temporary names are made under, or "" when none is set.
func (s *Store) TempDomain(ctx context.Context) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM temp_domain WHERE id = 1`).Scan(&name)
	return name, err
}

// SetTempDomain sets the domain temporary names are made under; "" clears it. It refuses, with
// ErrConflict, while any site has a temporary name.
func (s *Store) SetTempDomain(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var inUse int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vhosts WHERE temp_name IS NOT NULL`).Scan(&inUse); err != nil {
			return err
		}
		if inUse > 0 {
			return fmt.Errorf("%w: %d sites use a temporary name", ErrConflict, inUse)
		}
		_, err := tx.ExecContext(ctx, `UPDATE temp_domain SET name = ? WHERE id = 1`, name)
		return err
	})
}

// SetVhostStorage records whether a redirect vhost has its private file space.
func (s *Store) SetVhostStorage(ctx context.Context, n int, on bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET storage = ? WHERE n = ? AND kind = 'redirect'`, on, n)
	return affectedOne(res, err, fmt.Sprintf("redirect vhost %d", n))
}

// SetVhostRedirect changes where a redirect vhost sends its visitors.
func (s *Store) SetVhostRedirect(ctx context.Context, n int, r Redirect) error {
	res, err := s.db.ExecContext(ctx, `UPDATE vhosts SET redirect_url = ?, redirect_code = ?, redirect_keep_path = ?
		WHERE n = ? AND kind = 'redirect'`, r.URL, r.Code, r.KeepPath, n)
	if isConstraint(err) {
		return fmt.Errorf("%w: redirect code %d", ErrConflict, r.Code)
	}
	return affectedOne(res, err, fmt.Sprintf("redirect vhost %d", n))
}

// DeleteVhost removes a vhost and, by cascade, its domains, databases, accounts, and
// certificates. Its number stays used.
func (s *Store) DeleteVhost(ctx context.Context, n int) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vhosts WHERE n = ?`, n)
	return affectedOne(res, err, fmt.Sprintf("vhost %d", n))
}
