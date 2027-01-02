package validate

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// App vhost bounds. Ports stay below 32768, where Linux starts picking ports by itself: a
// program confined to one port can still be given one of those.
const (
	MinAppPort     = 1024
	MaxAppPort     = 32767
	MaxAppArgs     = 20
	MaxAppEnv      = 50
	MaxAppNetworks = 100
	maxAppProgram  = 200
	maxAppEnvValue = 4096
)

// reservedAppPorts are MariaDB's and the panel's.
var reservedAppPorts = []int{3306, 8080, 8443}

var appEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)

// AppProgram checks a program's path relative to the vhost's private folder, such as
// "epp/si-web-client-linux".
func AppProgram(path string) error {
	if len(path) > maxAppProgram || !cronScriptPattern.MatchString(path) {
		return invalid("program %q: give a path inside the private folder, such as app/server, using letters, digits, ., _, - and /", path)
	}
	return nil
}

// AppArgs checks a program's arguments, which go into its unit's ExecStart= as they are.
func AppArgs(args []string) error {
	if len(args) > MaxAppArgs {
		return invalid("at most %d arguments", MaxAppArgs)
	}
	return argWords(args)
}

// AppPort checks the port a program listens on.
func AppPort(port int) error {
	if port < MinAppPort || port > MaxAppPort {
		return invalid("port %d: choose one from %d to %d", port, MinAppPort, MaxAppPort)
	}
	if slices.Contains(reservedAppPorts, port) {
		return invalid("port %d belongs to the panel or the database server", port)
	}
	return nil
}

// AppEnv checks a program's environment settings. Errors name the setting, never its value.
// Names starting LD_ steer the program loader, and PORT and HOME are Paddock's to set.
func AppEnv(env map[string]string) error {
	if len(env) > MaxAppEnv {
		return invalid("at most %d environment settings", MaxAppEnv)
	}
	for name, value := range env {
		if !appEnvName.MatchString(name) {
			return invalid("environment setting %q: use letters, digits and _, not starting with a digit", name)
		}
		if name == "PORT" || name == "HOME" || strings.HasPrefix(name, "LD_") {
			return invalid("environment setting %s cannot be set", name)
		}
		if len(value) > maxAppEnvValue || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return invalid("the value of %s must be one line of at most %d bytes", name, maxAppEnvValue)
		}
	}
	return nil
}

// AppNetworks checks the addresses and networks that may visit an app and returns them in
// canonical form, sorted and without repeats.
func AppNetworks(list []string) ([]string, error) {
	out := make([]string, 0, len(list))
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if addr, aerr := netip.ParseAddr(s); aerr == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			p, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		if err != nil || p.Addr().Is4In6() {
			return nil, invalid("%q is not an IP address or a network such as 192.0.2.0/24", s)
		}
		if p.Masked() != p {
			return nil, invalid("%s is an address inside %s; give the address alone or the network", s, p.Masked())
		}
		if p.Bits() == 0 {
			return nil, invalid("%s is every address; leave the list empty to let everyone in", s)
		}
		canon := p.String()
		if p.IsSingleIP() {
			canon = p.Addr().String()
		}
		out = append(out, canon)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxAppNetworks {
		return nil, invalid("at most %d addresses and networks", MaxAppNetworks)
	}
	return out, nil
}
