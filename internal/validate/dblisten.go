package validate

import (
	"net/netip"
	"strings"
)

// MinDBSourcePrefix is the widest source network a database listen address accepts.
const MinDBSourcePrefix = 8

// DBListenAddress checks an extra address for MariaDB to listen on: a unicast IPv4 address
// other than loopback, since MariaDB matches remote accounts by IPv4 network only.
func DBListenAddress(s string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() || !usableIPv4(a) {
		return "", invalid("listen address %q is not a unicast IPv4 address", s)
	}
	return a.String(), nil
}

// DBSourceNetwork checks a network allowed to reach a listen address: IPv4 in CIDR form with no
// host bits set, no wider than /8. A bare address is taken as /32.
func DBSourceNetwork(s string) (string, error) {
	in := strings.TrimSpace(s)
	if !strings.Contains(in, "/") {
		in += "/32"
	}
	p, err := netip.ParsePrefix(in)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < MinDBSourcePrefix || !usableIPv4(p.Addr()) {
		return "", invalid("source network %q is not an IPv4 address or network such as 10.8.0.0/24, at most /%d wide", s, MinDBSourcePrefix)
	}
	return p.String(), nil
}

// Netmask writes a source network as MariaDB's account host form, address/netmask.
func Netmask(network string) (string, error) {
	n, err := DBSourceNetwork(network)
	if err != nil {
		return "", err
	}
	p := netip.MustParsePrefix(n)
	var mask [4]byte
	for i := range p.Bits() {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	return p.Addr().String() + "/" + netip.AddrFrom4(mask).String(), nil
}

func usableIPv4(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast() &&
		a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
