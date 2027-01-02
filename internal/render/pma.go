package render

import (
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/validate"
)

// The phpMyAdmin site's fixed names and places.
const (
	// PMAUser runs the site's backend Apache and PHP-FPM; the RPM's sysusers file creates it.
	PMAUser = "paddock-pma"
	// PMABase holds the releases, the current link, the secret, and the writable folders.
	PMABase = "/var/lib/paddock/phpmyadmin"
	// PMAConfigDir holds the rendered config that every release's config.inc.php includes.
	PMAConfigDir = "/etc/paddock/phpmyadmin"
	// PMASignonSocket is where the panel hands sign-in tokens' accounts to signon.php; the
	// panel's tmpfiles entry creates its directory, which only paddock-pma may enter.
	PMASignonSocket = "/run/paddock/pma/signon.sock"
	pmaSignonDir    = "/run/paddock/pma"
	// pmaAddress is the address of vhost number 0, which no vhost has, so the loopback rule
	// that keeps vhost backends to the front Apache covers it too.
	pmaAddress = "127.64.0.0"
)

// PMASite is the validated description of the phpMyAdmin site.
type PMASite struct {
	hostname  string
	panelHost string
	php       PHP
}

// NewPMASite validates the site's hostname, the panel's hostname, and the PHP version it runs on.
func NewPMASite(hostname, panelHost, php string) (PMASite, error) {
	h, err := validate.Domain(hostname)
	if err != nil {
		return PMASite{}, err
	}
	ph, err := validate.Domain(panelHost)
	if err != nil {
		return PMASite{}, err
	}
	p, err := NewPHP(php)
	if err != nil {
		return PMASite{}, err
	}
	return PMASite{hostname: h, panelHost: ph, php: p}, nil
}

func (s PMASite) valid() error {
	if s.hostname == "" {
		return ErrUnvalidated
	}
	return nil
}

// Hostname returns the name the site is served at.
func (s PMASite) Hostname() string { return s.hostname }

// PHP returns the site's PHP version.
func (s PMASite) PHP() PHP { return s.php }

// HTTPDUnit returns the site's backend Apache unit.
func (s PMASite) HTTPDUnit() string { return "paddock-httpd@" + PMAUser + ".service" }

// FPMUnit returns the site's FPM unit for its PHP version.
func (s PMASite) FPMUnit() string { return PMAFPMUnit(s.php) }

// PMAFPMUnit returns the site's FPM unit for PHP version p.
func PMAFPMUnit(p PHP) string { return "paddock-php" + p.Tag() + "-fpm@" + PMAUser + ".service" }

// FPMSocketName is the site's FPM socket in its run directory.
func (s PMASite) FPMSocketName() string { return "php" + s.php.Tag() + ".sock" }

func (s PMASite) data() map[string]any {
	return map[string]any{
		"User": PMAUser, "Base": PMABase, "ConfigDir": PMAConfigDir, "Address": pmaAddress,
		"Hostname": s.hostname, "PanelHost": s.panelHost, "DBSocket": mariadb.Socket,
		"SignonSocket": PMASignonSocket, "SignonDir": pmaSignonDir,
		"FPMSocket": "/run/paddock/fpm/" + PMAUser + "/" + s.FPMSocketName(),
		// For the shared front and tmpfiles templates.
		"ID": PMAUser, "Primary": s.hostname, "Aliases": []string{}, "Domains": []string{s.hostname},
	}
}

// PMAConfigPath is the rendered config's path.
const PMAConfigPath = PMAConfigDir + "/config.inc.php"

// PMAFiles renders the site's files, front config excluded: backend Apache and FPM configs,
// their sandbox drop-ins, the phpMyAdmin config and sign-on script, and the FPM socket
// directory's tmpfiles entry.
func PMAFiles(s PMASite) ([]File, error) {
	if err := s.valid(); err != nil {
		return nil, err
	}
	data := s.data()
	data["Modules"] = backendModules
	var out []File
	for _, f := range []struct{ path, tmpl string }{
		{"/etc/paddock/httpd/" + PMAUser + ".conf", "pma-httpd.tmpl"},
		{"/etc/paddock/fpm/" + PMAUser + ".conf", "pma-fpm.tmpl"},
		{PMASandboxPath(s.HTTPDUnit()), "pma-sandbox.tmpl"},
		{PMASandboxPath(s.FPMUnit()), "pma-sandbox.tmpl"},
		{PMAConfigPath, "pma-config.tmpl"},
		{PMAConfigDir + "/signon.php", "pma-signon.tmpl"},
		{"/etc/tmpfiles.d/paddock-phpmyadmin.conf", "tmpfiles.tmpl"},
	} {
		r, err := file(f.path, f.tmpl, data)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// PMASandboxPath is the sandbox drop-in of one of the site's units.
func PMASandboxPath(unit string) string { return "/etc/systemd/system/" + unit + ".d/10-sandbox.conf" }

// PMAFrontPath is the site's front Apache config.
const PMAFrontPath = "/etc/httpd/conf.d/paddock-phpmyadmin.conf"

// PMAFront renders the site's front Apache config, with a certificate from mod_md.
func PMAFront(s PMASite) (File, error) {
	if err := s.valid(); err != nil {
		return File{}, err
	}
	data := s.data()
	data["TLS"] = string(TLSACME)
	data["Suspended"] = false
	data["Redirect"], data["AllowHTTP"], data["Temporary"] = nil, false, false
	data["Backend"], data["ProxyOptions"] = "http://" + pmaAddress + ":81/", siteProxyOptions
	data["Networks"] = []string(nil)
	return file(PMAFrontPath, "front.tmpl", data)
}

// PMAReleaseConfig is the config.inc.php placed in each release, which phpMyAdmin reads from
// its own folder; it only includes the rendered config.
func PMAReleaseConfig() []byte {
	return []byte("<?php\nrequire '" + PMAConfigPath + "';\n")
}
