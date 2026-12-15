package validate

import (
	"errors"
	"testing"
)

func TestDBListenAddress(t *testing.T) {
	for _, c := range []struct{ in, want string }{{"10.8.0.5", "10.8.0.5"}, {" 192.168.1.20 ", "192.168.1.20"}, {"203.0.113.7", "203.0.113.7"}} {
		if got, err := DBListenAddress(c.in); err != nil || got != c.want {
			t.Errorf("DBListenAddress(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", "*", "0.0.0.0", "::", "127.0.0.1", "127.0.0.2", "255.255.255.255", "224.0.0.1", "169.254.1.1",
		"fd00::5", "::ffff:10.8.0.5", "10.8.0.5/24", "db.example.com", "010.8.0.5", "10.8.0.5,10.8.0.6"} {
		if _, err := DBListenAddress(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("DBListenAddress(%q) accepted", in)
		}
	}
}

func TestDBSourceNetwork(t *testing.T) {
	for _, c := range []struct{ in, want string }{{"10.8.0.0/24", "10.8.0.0/24"}, {"10.8.0.7/32", "10.8.0.7/32"}, {" 172.16.0.0/12 ", "172.16.0.0/12"}, {"10.0.0.0/8", "10.0.0.0/8"}, {"192.168.100.100", "192.168.100.100/32"}, {" 10.8.0.7 ", "10.8.0.7/32"}} {
		if got, err := DBSourceNetwork(c.in); err != nil || got != c.want {
			t.Errorf("DBSourceNetwork(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", "0.0.0.0/0", "10.0.0.0/7", "10.8.0.5/24", "0.0.0.0", "127.0.0.1", "fd00::/64", "fd00::5", "010.8.0.5", "10.8.0.0/33", "127.0.0.0/8", "224.0.0.0/8", "10.8.0.0/255.255.255.0"} {
		if _, err := DBSourceNetwork(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("DBSourceNetwork(%q) accepted", in)
		}
	}
}

func TestNetmask(t *testing.T) {
	for in, want := range map[string]string{"10.8.0.0/24": "10.8.0.0/255.255.255.0", "10.8.0.7/32": "10.8.0.7/255.255.255.255", "172.16.0.0/12": "172.16.0.0/255.240.0.0"} {
		if got, err := Netmask(in); err != nil || got != want {
			t.Errorf("Netmask(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
