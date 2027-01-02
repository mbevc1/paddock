package validate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAppProgram(t *testing.T) {
	for _, ok := range []string{"server", "epp/si-web-client-linux", "a/b/c_1.2"} {
		if err := AppProgram(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/bin/sh", "../x", "a/../b", "a//b", "a/", ".hidden", "-rf", "a b", "a$b", "a%i", "a\nb", "a;b", strings.Repeat("a", 201)} {
		if AppProgram(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAppArgs(t *testing.T) {
	if err := AppArgs([]string{"--config=app/config.yaml", "-v", "a,b"}); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]string{{""}, {"a b"}, {"%i"}, {"$HOME"}, {"a\nExecStartPre=x"}, {`"`}, {`\x`}, {";"}, make([]string, MaxAppArgs+1)} {
		if AppArgs(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAppPort(t *testing.T) {
	for port, ok := range map[int]bool{8000: true, 1024: true, 32767: true, 0: false, 80: false, 1023: false, 32768: false,
		65536 + 8000: false, -1: false, 3306: false, 8080: false, 8443: false} {
		if err := AppPort(port); (err == nil) != ok {
			t.Errorf("port %d: %v", port, err)
		}
	}
}

func TestAppEnv(t *testing.T) {
	if err := AppEnv(map[string]string{"EPP_USER": "me", "_x1": `quotes " ' \ $HOME % # ; ž`, "EMPTY": ""}); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"", "1A", "A-B", "A=B", "A B", "A\nB", "PORT", "HOME", "LD_PRELOAD", strings.Repeat("A", 101)} {
		if AppEnv(map[string]string{name: "x"}) == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	for _, value := range []string{"hunter2\nB=1", "hunter2\x00", "hunter2\xff", "hunter2" + strings.Repeat("a", 4096)} {
		err := AppEnv(map[string]string{"KEY": value})
		if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "KEY") {
			t.Errorf("value %.12q: error %v; want one naming KEY without the value", value, err)
		}
	}
	many := map[string]string{}
	for i := range MaxAppEnv + 1 {
		many[fmt.Sprintf("A%d", i)] = ""
	}
	if AppEnv(many) == nil {
		t.Error("too many settings were accepted")
	}
}

func TestAppNetworks(t *testing.T) {
	got, err := AppNetworks([]string{"192.0.2.7", "2001:DB8::/32", "192.0.2.7/32", "198.51.100.0/24", "::ffff:192.0.2.9", "2001:db8:0::1"})
	want := []string{"192.0.2.7", "192.0.2.9", "198.51.100.0/24", "2001:db8::/32", "2001:db8::1"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("AppNetworks = %q, %v; want %q", got, err, want)
	}
	if got, err := AppNetworks(nil); err != nil || len(got) != 0 {
		t.Errorf("an empty list = %q, %v", got, err)
	}
	for _, bad := range []string{"", "example.com", "192.0.2", "192.0.2.7/24", "0.0.0.0/0", "::/0", "192.0.2.0/33", "fe80::1%eth0", "::ffff:192.0.2.0/120", "1.2.3.4 all granted", "1.2.3.4\n"} {
		if _, err := AppNetworks([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	many := make([]string, 0, 101)
	for i := range 101 {
		many = append(many, fmt.Sprintf("192.0.2.%d", i))
	}
	if _, err := AppNetworks(many); err == nil {
		t.Error("too many networks were accepted")
	}
}
