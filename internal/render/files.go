package render

import (
	"fmt"
	"strings"

	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/validate"
)

// backendModules is the explicit module set of each backend Apache (§7.2).
var backendModules = []string{
	"mpm_event", "unixd", "systemd", "authz_core", "authz_host", "authn_core", "authn_file",
	"auth_basic", "authz_user", "access_compat", "alias", "dir", "mime", "log_config", "setenvif",
	"env", "headers", "expires", "deflate", "filter", "rewrite", "remoteip", "proxy", "proxy_fcgi",
}

// BackendUnit renders the backend Apache unit template, shipped in the RPM.
func BackendUnit() (File, error) {
	return file("/usr/lib/systemd/system/paddock-httpd@.service", "httpd-unit.tmpl", nil)
}

// FPMUnit renders the FPM unit template for one installed PHP version.
func FPMUnit(p PHP) (File, error) {
	if p.version == "" {
		return File{}, ErrUnvalidated
	}
	return file("/etc/systemd/system/"+p.FPMUnitName(), "fpm-unit.tmpl",
		map[string]string{"Version": p.Version(), "Tag": p.Tag()})
}

// SandboxDropIns renders the sandbox drop-in for the vhost's backend and FPM units.
func SandboxDropIns(v Vhost) ([]File, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	var out []File
	for _, unit := range []string{v.HTTPDUnit(), v.FPMUnit()} {
		data := map[string]any{"OwnerID": v.ownerID, "ID": v.id, "FPM": true, "Library": map[string]string(nil), "Mail": false}
		// Apache only serves files and proxies PHP: it needs neither the library nor the mail socket.
		if unit == v.FPMUnit() {
			data["Library"], data["Mail"] = v.libraryData(), true
		}
		f, err := file("/etc/systemd/system/"+unit+".d/10-sandbox.conf", "sandbox.tmpl", data)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// SandboxProperties returns the vhost's sandbox as systemd-run --property values, so a
// one-off command runs confined like the vhost's own units.
func SandboxProperties(v Vhost) ([]string, error) {
	if err := v.validFiles(); err != nil {
		return nil, err
	}
	// One-off commands such as archive extracts work on the vhost's own files only. Only a site
	// has an FPM socket directory to bind.
	b, err := execute("sandbox.tmpl", map[string]any{"OwnerID": v.ownerID, "ID": v.id, "FPM": v.valid() == nil, "Library": map[string]string(nil), "Mail": false})
	if err != nil {
		return nil, err
	}
	return properties(b), nil
}

// LibraryTransferSuffix names the folder beside an owner's library that its archives are
// uploaded to and exported into, out of the vhosts' read-only view of the library.
const LibraryTransferSuffix = "-transfer"

// LibrarySandboxProperties returns the sandbox of a one-off command on the owner's library, as
// systemd-run --property values: it sees the library and its transfer folder alone.
func LibrarySandboxProperties(ownerID int64) ([]string, error) {
	dir, _, err := validate.OwnerLibrary(ownerID)
	if err != nil {
		return nil, err
	}
	lib := "/srv/www/" + dir
	b, err := execute("library-sandbox.tmpl", map[string]any{"OwnerID": ownerID, "Library": lib, "Transfer": lib + LibraryTransferSuffix})
	if err != nil {
		return nil, err
	}
	return properties(b), nil
}

// properties turns a rendered [Service] section into systemd-run --property values.
func properties(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "[") {
			out = append(out, line)
		}
	}
	return out
}

// OwnerSlice renders an owner's slice unit.
func OwnerSlice(l Limits) (File, error) {
	if err := l.valid(); err != nil {
		return File{}, err
	}
	return file("/etc/systemd/system/"+l.SliceName(), "slice.tmpl", l.data())
}

// UserSliceDropIn renders the limits drop-in for the vhost user's login slice.
func UserSliceDropIn(v Vhost, l Limits) (File, error) {
	if err := v.validFiles(); err != nil {
		return File{}, err
	}
	if err := l.valid(); err != nil {
		return File{}, err
	}
	return file(fmt.Sprintf("/etc/systemd/system/user-%d.slice.d/limits.conf", v.UID()), "slice.tmpl", l.data())
}

func (v Vhost) data() map[string]any {
	return map[string]any{
		"ID": v.id, "Address": v.Address(), "Primary": v.Primary(), "Aliases": v.Aliases(),
		"Domains": v.domains, "PMMaxChildren": v.pmMaxChildren, "UID": v.UID(), "FPMSocket": v.FPMSocket(),
	}
}

// BackendHTTPD renders the vhost's backend Apache config.
func BackendHTTPD(v Vhost) (File, error) {
	if err := v.valid(); err != nil {
		return File{}, err
	}
	data := v.data()
	data["Modules"] = backendModules
	return file("/etc/paddock/httpd/"+v.id+".conf", "backend-httpd.tmpl", data)
}

// FPM renders the vhost's PHP-FPM config.
func FPM(v Vhost) (File, error) {
	if err := v.valid(); err != nil {
		return File{}, err
	}
	data := v.data()
	data["DBSocket"] = mariadb.Socket
	data["PHP"] = v.phpSettings
	data["PostMaxMB"] = max(v.phpSettings.UploadMaxMB, minPostMaxMB)
	data["LibraryPath"] = v.LibraryPath()
	return file("/etc/paddock/fpm/"+v.id+".conf", "fpm.tmpl", data)
}

// TLS selects how the front vhost gets its certificate.
type TLS string

// TLS sources.
const (
	TLSACME   TLS = "acme"
	TLSUpload TLS = "upload"
)

// FrontOptions select the front vhost variant.
type FrontOptions struct {
	TLS TLS
	// Suspended makes the vhost answer 503 instead of proxying.
	Suspended bool
}

// CertPaths returns where an uploaded certificate chain and key for the vhost are stored.
func CertPaths(v Vhost) (chain, key string) {
	return "/etc/pki/paddock/" + v.id + ".crt", "/etc/pki/paddock/" + v.id + ".key"
}

// Front renders the vhost's front Apache config.
func Front(v Vhost, opts FrontOptions) (File, error) {
	if err := v.built(); err != nil {
		return File{}, err
	}
	if opts.TLS != TLSACME && opts.TLS != TLSUpload {
		return File{}, fmt.Errorf("%w: TLS source %q", validate.ErrInvalid, opts.TLS)
	}
	data := v.data()
	data["TLS"] = string(opts.TLS)
	data["Suspended"] = opts.Suspended
	data["CertFile"], data["KeyFile"] = CertPaths(v)
	data["AllowHTTP"] = v.allowHTTP
	data["Backend"], data["ProxyOptions"] = v.backend()
	data["Networks"] = []string(nil)
	if v.app != nil {
		data["Networks"] = v.app.Networks
	}
	data["Temporary"] = v.temp != ""
	if v.temp != "" {
		data["Primary"], data["Aliases"], data["Domains"] = v.temp, []string{}, []string{v.temp}
		data["TLS"], data["AllowHTTP"] = string(TLSACME), false
	}
	data["Redirect"] = nil
	if r := v.redirect; r != nil {
		data["Redirect"] = map[string]any{"URL": r.url, "Code": r.code, "KeepPath": r.keepPath}
	}
	return file("/etc/httpd/conf.d/paddock-"+v.id+".conf", "front.tmpl", data)
}

// MountUnitName returns the systemd mount unit name for an absolute path, as
// systemd-escape --path --suffix=mount does.
func MountUnitName(path string) string {
	trimmed := strings.Trim(path, "/")
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == ':',
			c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	if b.Len() == 0 {
		return "-.mount"
	}
	return b.String() + ".mount"
}

func mountUnit(what, where, typ, options string) (File, error) {
	return file("/etc/systemd/system/"+MountUnitName(where), "mount.tmpl",
		map[string]string{"What": what, "Where": where, "Type": typ, "Options": options})
}

// JailMount renders the mount unit that binds the vhost's directory into its SFTP jail.
func JailMount(v Vhost) (File, error) {
	if err := v.validFiles(); err != nil {
		return File{}, err
	}
	return mountUnit("/srv/www/"+v.id, v.JailDir(), "none", "bind")
}

// AuthorizedKeys renders the vhost's authorized_keys file for sshd; each key is validated
// again here.
func AuthorizedKeys(v Vhost, keys []string) (File, error) {
	if err := v.validFiles(); err != nil {
		return File{}, err
	}
	return authorizedKeys(v.id, keys)
}

// OwnerAuthorizedKeys renders the authorized keys of an owner's SFTP account (§19.1).
func OwnerAuthorizedKeys(ownerID int64, keys []string) (File, error) {
	name, _, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return File{}, err
	}
	return authorizedKeys(name, keys)
}

// OwnerUserSliceDropIn renders the limits drop-in for the owner account's login slice.
func OwnerUserSliceDropIn(l Limits) (File, error) {
	if err := l.valid(); err != nil {
		return File{}, err
	}
	_, uid, err := validate.OwnerAccount(l.ownerID)
	if err != nil {
		return File{}, err
	}
	return file(fmt.Sprintf("/etc/systemd/system/user-%d.slice.d/limits.conf", uid), "slice.tmpl", l.data())
}

func authorizedKeys(account string, keys []string) (File, error) {
	var b strings.Builder
	for _, k := range keys {
		canon, err := validate.SSHPublicKey(k)
		if err != nil {
			return File{}, err
		}
		b.WriteString(canon)
		b.WriteByte('\n')
	}
	return File{Path: "/etc/ssh/authorized_keys/" + account, Data: []byte(b.String()), Mode: fileMode}, nil
}

// Tmpfiles renders the tmpfiles.d entry that recreates the vhost's FPM socket directory at
// boot, since /run is empty after a restart.
func Tmpfiles(v Vhost) (File, error) {
	if err := v.valid(); err != nil {
		return File{}, err
	}
	return file("/etc/tmpfiles.d/paddock-"+v.id+".conf", "tmpfiles.tmpl", v.data())
}
