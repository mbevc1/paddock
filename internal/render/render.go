// Package render produces the host files from docs/plan.md §7. Inputs are types that only
// the constructors in this package can build, after validation, so no raw string reaches a
// template.
package render

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"text/template"

	"github.com/mbevc1/paddock/internal/validate"
)

//go:embed templates/*.tmpl
var templateFiles embed.FS

var templates = template.Must(template.New("").
	Option("missingkey=error").
	Funcs(template.FuncMap{"join": strings.Join}).
	ParseFS(templateFiles, "templates/*.tmpl"))

// ErrUnvalidated reports a zero value passed where a constructed one is required.
var ErrUnvalidated = errors.New("render input was not built by its constructor")

// File is one rendered host file. Path is absolute on the target host.
type File struct {
	Path string
	Data []byte
	Mode fs.FileMode
	// GID, when not 0, is the file's group, so a service in that group can read it.
	GID int
}

const fileMode fs.FileMode = 0o644

func execute(name string, data any) ([]byte, error) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		return nil, fmt.Errorf("render %s: %w", name, err)
	}
	return buf.Bytes(), nil
}

func file(path, tmpl string, data any) (File, error) {
	b, err := execute(tmpl, data)
	if err != nil {
		return File{}, err
	}
	return File{Path: path, Data: b, Mode: fileMode}, nil
}

// PHP is a validated PHP version.
type PHP struct{ version string }

// NewPHP validates a PHP version such as "8.3".
func NewPHP(version string) (PHP, error) {
	if err := validate.PHPVersion(version); err != nil {
		return PHP{}, err
	}
	return PHP{version: version}, nil
}

// Version returns the version, for example "8.3".
func (p PHP) Version() string { return p.version }

// Tag returns the version without the dot, for example "83".
func (p PHP) Tag() string { return strings.ReplaceAll(p.version, ".", "") }

// FPMUnitName returns the FPM template unit for this version, for example
// "paddock-php83-fpm@.service".
func (p PHP) FPMUnitName() string { return "paddock-php" + p.Tag() + "-fpm@.service" }

// Vhost is the validated description of one vhost.
type Vhost struct {
	n             int
	id            string
	ownerID       int64
	php           PHP
	domains       []string
	pmMaxChildren int
	phpSettings   PHPSettings
	// library is the owner's library folder below /srv/www when the vhost reads it.
	library string
	// redirect is set on a redirect vhost, which has only a front config.
	redirect *redirect
	// app is set on an app vhost, which has a front config, a private folder and its program's
	// unit.
	app *App
	// allowHTTP makes the front proxy port 80 to the site instead of redirecting to HTTPS.
	allowHTTP bool
	// storage gives a redirect vhost its private file space, which JailMount, UserSliceDropIn
	// and AuthorizedKeys render.
	storage bool
	// temp is a site's or app's temporary name, which the front serves instead of its domains.
	temp string
}

type redirect struct {
	url      string
	code     int
	keepPath bool
}

// PHPSettings are the PHP limits a vhost's FPM pool sets with php_admin_value, so the
// vhost's code cannot raise them.
type PHPSettings struct {
	MemoryLimitMB int
	UploadMaxMB   int
	MaxExecutionS int
}

// DefaultPHPSettings are PHP's own defaults, which NewVhost starts from.
var DefaultPHPSettings = PHPSettings{MemoryLimitMB: 128, UploadMaxMB: 2, MaxExecutionS: 30}

// minPostMaxMB is PHP's default post_max_size, which a small upload size does not lower.
const minPostMaxMB = 8

// NewVhost validates everything a vhost's files are rendered from. Aliases must not repeat
// the primary domain or each other.
func NewVhost(n int, ownerID int64, php, primary string, aliases []string, pmMaxChildren int) (Vhost, error) {
	id, err := validate.VhostNumber(n)
	if err != nil {
		return Vhost{}, err
	}
	if err := validate.OwnerID(ownerID); err != nil {
		return Vhost{}, err
	}
	p, err := NewPHP(php)
	if err != nil {
		return Vhost{}, err
	}
	if pmMaxChildren < 1 {
		return Vhost{}, fmt.Errorf("%w: pm.max_children %d", validate.ErrInvalid, pmMaxChildren)
	}
	domains, err := vhostDomains(primary, aliases)
	if err != nil {
		return Vhost{}, err
	}
	v := Vhost{n: n, id: id, ownerID: ownerID, php: p, domains: domains, pmMaxChildren: pmMaxChildren,
		phpSettings: DefaultPHPSettings}
	return v, v.checkJailUnit()
}

func (v Vhost) checkJailUnit() error {
	if unit := v.JailMountUnit(); len(unit) > maxUnitName {
		return fmt.Errorf("%w: primary domain %s is too long for its SFTP folder: the mount unit name would be %d characters, and systemd allows %d",
			validate.ErrInvalid, v.Primary(), len(unit), maxUnitName)
	}
	return nil
}

// NewRedirectVhost validates a redirect vhost (§20), which sends every request for its
// domains to target with status code; keepPath appends the requested path to target. Only
// Front and CertPaths accept it.
func NewRedirectVhost(n int, ownerID int64, primary string, aliases []string, target string, code int, keepPath bool) (Vhost, error) {
	id, err := validate.VhostNumber(n)
	if err != nil {
		return Vhost{}, err
	}
	if err := validate.OwnerID(ownerID); err != nil {
		return Vhost{}, err
	}
	domains, err := vhostDomains(primary, aliases)
	if err != nil {
		return Vhost{}, err
	}
	canon, err := validate.RedirectURL(target, keepPath)
	if err != nil {
		return Vhost{}, err
	}
	if canon != target {
		return Vhost{}, fmt.Errorf("%w: redirect URL %q is not in canonical form", validate.ErrInvalid, target)
	}
	if err := validate.RedirectCode(code); err != nil {
		return Vhost{}, err
	}
	return Vhost{n: n, id: id, ownerID: ownerID, domains: domains,
		redirect: &redirect{url: target, code: code, keepPath: keepPath}}, nil
}

func vhostDomains(primary string, aliases []string) ([]string, error) {
	domains := make([]string, 0, 1+len(aliases))
	seen := map[string]bool{}
	for _, d := range append([]string{primary}, aliases...) {
		canon, err := validate.Domain(d)
		if err != nil {
			return nil, err
		}
		if seen[canon] {
			return nil, fmt.Errorf("%w: domain %s listed twice", validate.ErrInvalid, canon)
		}
		seen[canon] = true
		domains = append(domains, canon)
	}
	return domains, nil
}

// maxUnitName is the longest unit name systemd accepts, which also fits a file name. The jail
// mount unit escapes each "-" in the primary domain as \x2d, so a long, hyphenated domain can
// exceed it.
const maxUnitName = 255

// WithPHP returns the vhost with its PHP limits replaced; memoryCapMB is the owner's memory
// limit, which the PHP memory limit may not exceed.
func (v Vhost) WithPHP(s PHPSettings, memoryCapMB int) (Vhost, error) {
	if err := validate.PHPLimits(s.MemoryLimitMB, s.UploadMaxMB, s.MaxExecutionS, memoryCapMB); err != nil {
		return Vhost{}, err
	}
	v.phpSettings = s
	return v, nil
}

// LibraryView is where a vhost that reads its owner's library sees it (§19.3).
const LibraryView = "/srv/lib"

// WithLibrary returns the vhost reading its owner's library, read-only, or not.
func (v Vhost) WithLibrary(on bool) (Vhost, error) {
	v.library = ""
	if !on {
		return v, nil
	}
	dir, _, err := validate.OwnerLibrary(v.ownerID)
	if err != nil {
		return Vhost{}, err
	}
	v.library = dir
	return v, nil
}

// LibraryPath returns where the vhost's PHP sees its owner's library, or "" when it does not
// read it.
func (v Vhost) LibraryPath() string {
	if v.library == "" {
		return ""
	}
	return LibraryView + "/" + path.Base(v.library)
}

// libraryData is the sandbox's read-only bind of the library, or nil.
func (v Vhost) libraryData() map[string]string {
	if v.library == "" {
		return nil
	}
	return map[string]string{"Source": "/srv/www/" + v.library, "Path": v.LibraryPath()}
}

// WithAllowHTTP returns the site answering plain HTTP itself, or redirecting it to HTTPS.
func (v Vhost) WithAllowHTTP(on bool) (Vhost, error) {
	if on && v.redirect != nil {
		return Vhost{}, fmt.Errorf("%w: %s is a redirect vhost", validate.ErrInvalid, v.id)
	}
	v.allowHTTP = on
	return v, nil
}

// PHPSettings returns the vhost's PHP limits.
func (v Vhost) PHPSettings() PHPSettings { return v.phpSettings }

// valid refuses a vhost not built by NewVhost, so a redirect or app vhost never reaches the
// renderers of a site's files.
func (v Vhost) valid() error {
	if err := v.built(); err != nil {
		return err
	}
	if v.redirect != nil {
		return fmt.Errorf("%w: %s is a redirect vhost", validate.ErrInvalid, v.id)
	}
	if v.app != nil {
		return fmt.Errorf("%w: %s is an app vhost", validate.ErrInvalid, v.id)
	}
	return nil
}

func (v Vhost) built() error {
	if v.id == "" {
		return ErrUnvalidated
	}
	return nil
}

// IsRedirect reports a vhost built by NewRedirectVhost.
func (v Vhost) IsRedirect() bool { return v.redirect != nil }

// WithStorage gives a redirect vhost its private file space (§20), or takes it away.
func (v Vhost) WithStorage(on bool) (Vhost, error) {
	if err := v.built(); err != nil {
		return Vhost{}, err
	}
	if on && v.redirect == nil {
		return Vhost{}, fmt.Errorf("%w: %s is no redirect and always has files", validate.ErrInvalid, v.id)
	}
	v.storage = on
	return v, nil
}

// WithTempName makes the front serve a site under name alone, with a Let's Encrypt certificate
// for it, or under its own domains again when name is empty.
func (v Vhost) WithTempName(name string) (Vhost, error) {
	if err := v.built(); err != nil {
		return Vhost{}, err
	}
	if name == "" {
		v.temp = ""
		return v, nil
	}
	if v.redirect != nil {
		return Vhost{}, fmt.Errorf("%w: %s is a redirect vhost, which has nothing to stage", validate.ErrInvalid, v.id)
	}
	d, err := validate.Domain(name)
	if err != nil {
		return Vhost{}, err
	}
	v.temp = d
	return v, nil
}

// TempName returns the site's temporary name, or "".
func (v Vhost) TempName() string { return v.temp }

// ServedNames returns the names the front answers: the temporary name alone while one is set,
// else the primary domain and the aliases. The first is mod_md's name for the certificate.
func (v Vhost) ServedNames() []string {
	if v.temp != "" {
		return []string{v.temp}
	}
	return slices.Clone(v.domains)
}

// validFiles refuses a vhost without a Linux user and files: a redirect without its private
// file space.
func (v Vhost) validFiles() error {
	if err := v.built(); err != nil {
		return err
	}
	if v.redirect != nil && !v.storage {
		return fmt.Errorf("%w: %s is a redirect vhost without files", validate.ErrInvalid, v.id)
	}
	return nil
}

// ID returns the vhost ID, for example "v00012".
func (v Vhost) ID() string { return v.id }

// UID returns the vhost user's UID and GID.
func (v Vhost) UID() int { return validate.VhostUIDBase + v.n }

// Address returns the backend loopback address without port.
func (v Vhost) Address() string { return fmt.Sprintf("127.64.%d.%d", v.n>>8, v.n&255) }

// PHP returns the vhost's PHP version.
func (v Vhost) PHP() PHP { return v.php }

// Primary returns the primary domain.
func (v Vhost) Primary() string { return v.domains[0] }

// Aliases returns the alias domains.
func (v Vhost) Aliases() []string { return v.domains[1:] }

// HTTPDUnit returns the backend unit instance, for example "paddock-httpd@v00012.service".
func (v Vhost) HTTPDUnit() string { return "paddock-httpd@" + v.id + ".service" }

// JailDir is where the vhost's files appear in its SFTP jail: a directory named after the
// primary domain, which never changes, so an SFTP user sees which site they are in.
func (v Vhost) JailDir() string { return "/srv/jail/" + v.id + "/" + v.Primary() }

// JailMountUnit is the mount unit that binds the vhost's files to JailDir.
func (v Vhost) JailMountUnit() string { return MountUnitName(v.JailDir()) }

// FPMUnit returns the FPM unit instance for the vhost's PHP version.
func (v Vhost) FPMUnit() string { return "paddock-php" + v.php.Tag() + "-fpm@" + v.id + ".service" }

// FPMSocketName is the vhost's FPM socket in its run directory. Each PHP version has its own,
// so a switch starts the new master while the old one still listens.
func (v Vhost) FPMSocketName() string { return "php" + v.php.Tag() + ".sock" }

// FPMSocket is the full path of the vhost's FPM socket.
func (v Vhost) FPMSocket() string { return "/run/paddock/fpm/" + v.id + "/" + v.FPMSocketName() }

// Limits are the resource limits rendered into slices.
type Limits struct {
	ownerID     int64
	memoryMaxMB int
	cpuQuotaPct int
	tasksMax    int
}

// NewLimits validates an owner's slice limits.
func NewLimits(ownerID int64, memoryMaxMB, cpuQuotaPct, tasksMax int) (Limits, error) {
	if err := validate.OwnerID(ownerID); err != nil {
		return Limits{}, err
	}
	if memoryMaxMB < 1 || cpuQuotaPct < 1 || tasksMax < 1 {
		return Limits{}, fmt.Errorf("%w: slice limits must be positive", validate.ErrInvalid)
	}
	return Limits{ownerID: ownerID, memoryMaxMB: memoryMaxMB, cpuQuotaPct: cpuQuotaPct, tasksMax: tasksMax}, nil
}

// SliceName returns the owner slice, for example "paddock-owner-3.slice".
func (l Limits) SliceName() string { return fmt.Sprintf("paddock-owner-%d.slice", l.ownerID) }

func (l Limits) valid() error {
	if l.ownerID == 0 {
		return ErrUnvalidated
	}
	return nil
}

func (l Limits) data() map[string]any {
	mem := fmt.Sprintf("%dM", l.memoryMaxMB)
	if l.memoryMaxMB%1024 == 0 {
		mem = fmt.Sprintf("%dG", l.memoryMaxMB/1024)
	}
	return map[string]any{"MemoryMax": mem, "CPUQuotaPct": l.cpuQuotaPct, "TasksMax": l.tasksMax}
}
