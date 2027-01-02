package render

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// App is what an app vhost runs.
type App struct {
	// Program is the program's path relative to AppDir.
	Program  string
	Args     []string
	Env      map[string]string
	Port     int
	Networks []string
}

// NewAppVhost validates an app vhost (§21), whose front proxies to the program's port on
// 127.0.0.1.
func NewAppVhost(n int, ownerID int64, primary string, aliases []string, a App) (Vhost, error) {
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
	for _, err := range []error{validate.AppProgram(a.Program), validate.AppArgs(a.Args), validate.AppEnv(a.Env), validate.AppPort(a.Port)} {
		if err != nil {
			return Vhost{}, err
		}
	}
	networks, err := validate.AppNetworks(a.Networks)
	if err != nil {
		return Vhost{}, err
	}
	a.Args, a.Env, a.Networks = slices.Clone(a.Args), maps.Clone(a.Env), networks
	v := Vhost{n: n, id: id, ownerID: ownerID, domains: domains, app: &a}
	return v, v.checkJailUnit()
}

// IsApp reports a vhost built by NewAppVhost.
func (v Vhost) IsApp() bool { return v.app != nil }

// AppDir is where an app's program is and runs.
func (v Vhost) AppDir() string { return "/srv/www/" + v.id + "/private" }

// AppUnit returns the unit of the vhost's program, for example "paddock-app-v00012.service".
func (v Vhost) AppUnit() string { return "paddock-app-" + v.id + ".service" }

func (v Vhost) appEnvPath() string { return "/etc/paddock/apps/" + v.id + ".env" }

// AppFiles renders the unit that runs an app vhost's program and the environment file it reads,
// which only root may, since it can hold secrets.
func AppFiles(v Vhost) (unit, env File, err error) {
	if err := v.built(); err != nil {
		return File{}, File{}, err
	}
	if v.app == nil {
		return File{}, File{}, fmt.Errorf("%w: %s runs no app", validate.ErrInvalid, v.id)
	}
	unit, err = file("/etc/systemd/system/"+v.AppUnit(), "app-unit.tmpl", map[string]any{
		"ID": v.id, "OwnerID": v.ownerID, "FPM": false, "Mail": false, "Library": map[string]string(nil),
		"Dir": v.AppDir(), "EnvFile": v.appEnvPath(), "Port": v.app.Port,
		"Program": path.Join(v.AppDir(), v.app.Program), "Args": v.app.Args, "Unit": strings.TrimSuffix(v.AppUnit(), ".service"),
	})
	if err != nil {
		return File{}, File{}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PORT=%d\n", v.app.Port)
	for _, name := range slices.Sorted(maps.Keys(v.app.Env)) {
		fmt.Fprintf(&b, "%s=\"%s\"\n", name, envEscaper.Replace(v.app.Env[name]))
	}
	return unit, File{Path: v.appEnvPath(), Data: []byte(b.String()), Mode: 0o600}, nil
}

// envEscaper escapes what systemd unescapes in a double-quoted EnvironmentFile= value
// (SHELL_NEED_ESCAPE in systemd's escape.h).
var envEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`)

const siteProxyOptions = "timeout=310"

// backend is where the front proxies the vhost to, and the proxy's options.
func (v Vhost) backend() (url, options string) {
	if v.app == nil {
		return "http://" + v.Address() + ":81/", siteProxyOptions
	}
	// Without retry=0 one refused connection makes Apache answer 503 for a minute, even once the
	// program is back.
	return "http://127.0.0.1:" + strconv.Itoa(v.app.Port) + "/", "retry=0 connectiontimeout=3 timeout=310"
}
