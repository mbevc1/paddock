package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// fakeIDMaps records ID-mapped mounts in the test's mount table, so the code under test sees
// them as it would see real ones.
type fakeIDMaps struct {
	mountinfo string
	mounts    []system.IDMount
	binds     []string
	unmounted []string
	resets    int
	fail      error
}

func (f *fakeIDMaps) Reset() error { f.resets++; return nil }

func (f *fakeIDMaps) Mount(_ context.Context, m system.IDMount) error {
	if f.fail != nil {
		return f.fail
	}
	f.mounts = append(f.mounts, m)
	return f.addMount(m.Target)
}

func (f *fakeIDMaps) addMount(target string) error {
	b, err := os.ReadFile(f.mountinfo)
	if err != nil {
		return err
	}
	return os.WriteFile(f.mountinfo, append(b, []byte("99 1 0:1 /v "+target+" rw - xfs /dev/vdb rw\n")...), 0o600)
}

func (f *fakeIDMaps) Bind(source, target string) error {
	f.binds = append(f.binds, source+" "+target)
	return f.addMount(target)
}

func (f *fakeIDMaps) Unmount(target string) error {
	f.unmounted = append(f.unmounted, target)
	b, err := os.ReadFile(f.mountinfo)
	if err != nil {
		return err
	}
	var keep []string
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if fields := strings.Fields(line); len(fields) > 4 && fields[4] == target {
			continue
		}
		if line != "" {
			keep = append(keep, line)
		}
	}
	out := strings.Join(keep, "\n")
	if out != "" {
		out += "\n"
	}
	return os.WriteFile(f.mountinfo, []byte(out), 0o600)
}

func (f *fakeIDMaps) targets() []string {
	var out []string
	for _, m := range f.mounts {
		out = append(out, m.Target)
	}
	return out
}

func TestOwnerJailFollowsTheOwnersVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	maps := e.host.IDMaps.(*fakeIDMaps)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	if len(maps.mounts) != 0 {
		t.Fatalf("mounted without an owner account: %+v", maps.mounts)
	}

	var view OwnerAccountView
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, &view); err != nil {
		t.Fatal(err)
	}
	jail := filepath.Join(e.root, "srv/jail/o00001")
	want := system.IDMount{Source: filepath.Join(e.root, "srv/www/v00001"), Target: filepath.Join(jail, "shop.example.com"),
		Inside: 1000000001, Outside: 1000100001, Limit: 1}
	if !slices.Equal(maps.mounts, []system.IDMount{want}) {
		t.Fatalf("mounts = %+v, want %+v", maps.mounts, want)
	}

	// A second vhost of the owner joins the jail as soon as it exists, counting the live mount
	// in the window's limit.
	args := createArgs(o)
	args.PrimaryDomain, args.Aliases = "blog.example.com", nil
	if v := runJob(t, web, "vhost.create", owner, args); v.Status != state.JobSucceeded {
		t.Fatalf("second create: %+v", v)
	}
	if len(maps.mounts) != 2 || maps.mounts[1].Target != filepath.Join(jail, "blog.example.com") || maps.mounts[1].Limit != 2 {
		t.Fatalf("second mount = %+v", maps.mounts)
	}

	// After a reboot the mounts are gone; the agent's start mounts them again.
	if err := os.WriteFile(e.host.FS.MountInfo, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	RestoreOwnerJails(ctx, e.store, e.host, e.host.logger())
	if maps.resets != 1 {
		t.Errorf("restore reset the namespace limit %d times, want 1", maps.resets)
	}
	if got := maps.targets()[2:]; !slices.Equal(got, []string{filepath.Join(jail, "blog.example.com"), filepath.Join(jail, "shop.example.com")}) {
		t.Errorf("restored mounts = %q", got)
	}

	// Deleting a vhost takes it out of the jail first.
	if v := runJob(t, web, "vhost.delete", owner, VhostDeleteArgs{VhostID: "v00002", Confirm: "blog.example.com"}); v.Status != state.JobSucceeded {
		t.Fatalf("delete: %+v", v)
	}
	if !slices.Contains(maps.unmounted, filepath.Join(jail, "blog.example.com")) {
		t.Errorf("delete did not unmount the vhost: %q", maps.unmounted)
	}
	if _, err := os.Stat(filepath.Join(jail, "blog.example.com")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("deleted vhost's folder left in the jail: %v", err)
	}

	// Removing the account unmounts what is left before it removes the jail.
	if err := e.client(0).Await(ctx, "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(maps.unmounted, filepath.Join(jail, "shop.example.com")) {
		t.Errorf("account delete did not unmount: %q", maps.unmounted)
	}
	if _, err := os.Stat(jail); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("jail left: %v", err)
	}
}

func TestOwnerAccountCreateUndoesAFailedMount(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	if v := runJob(t, web, "vhost.create", owner, createArgs(o)); v.Status != state.JobSucceeded {
		t.Fatalf("create: %+v", v)
	}
	e.host.IDMaps.(*fakeIDMaps).fail = errors.New("mount_setattr: invalid argument")
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err == nil {
		t.Fatal("create succeeded although the mount failed")
	}
	if _, err := e.store.GetOwnerAccount(ctx, o.ID); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("account left after a failed mount: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "srv/jail/o00001")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("jail left after a failed mount: %v", err)
	}
}
