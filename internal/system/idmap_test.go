package system

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIDMapperRefusesBadInput(t *testing.T) {
	for _, m := range []IDMount{
		{Source: "/srv/www/v00001", Target: "/srv/jail/o00001/a", Inside: 1000000001, Outside: 1000100001},
		{Source: "/srv/www/v00001", Target: "/srv/jail/o00001/a", Limit: 1, Outside: 1000100001},
		{Source: "/srv/www/v00001", Target: "/srv/jail/o00001/a", Limit: 1, Inside: 1000000001},
	} {
		if err := (IDMapper{}).Mount(context.Background(), m); err == nil {
			t.Errorf("Mount(%+v) succeeded", m)
		}
	}
}

// Whether or not this machine lets the test create the namespace, the window must close the
// limit again.
func TestIDMapperWindowClosesTheLimit(t *testing.T) {
	sysctl := filepath.Join(t.TempDir(), "max_user_namespaces")
	if err := os.WriteFile(sysctl, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	x := IDMapper{Sysctl: sysctl}
	fd, err := x.window(IDMount{Inside: os.Getuid() + 1, Outside: os.Getuid() + 1, Limit: 3})
	if err == nil {
		_ = unix.Close(fd)
	}
	if b, _ := os.ReadFile(sysctl); string(b) != "0" {
		t.Errorf("limit after the window = %q, want 0", b)
	}
}

func TestIDMapperResetClosesTheLimit(t *testing.T) {
	sysctl := filepath.Join(t.TempDir(), "max_user_namespaces")
	if err := os.WriteFile(sysctl, []byte("4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (IDMapper{Sysctl: sysctl}).Reset(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(sysctl); string(b) != "0" {
		t.Errorf("limit after Reset = %q, want 0", b)
	}
}
