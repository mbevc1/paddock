// Command paddock-idmap is a phase 0 helper for poc/12-idmap.sh (§19.2): it creates a user
// namespace and an ID-mapped mount the way the agent will, since EL9's util-linux cannot.
// It changes the host as root; run it only on a disposable VM.
//
//	paddock-idmap probe [--limit N]
//	paddock-idmap mount --from DIR --to DIR --map VHOST_UID:OWNER_UID [--limit N]
//
// --limit sets user.max_user_namespaces while the namespace is created and restores the
// previous value afterwards. Exit codes: 0 done, 1 failed, 2 usage, 3 the namespace limit
// refused a new user namespace (ENOSPC).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxUserNS = "/proc/sys/user/max_user_namespaces"
	exitLimit = 3
)

// idMap is one uid and gid map line: ids inside the namespace and the host ids they stand for.
type idMap struct{ inside, outside int }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "probe":
		err = probe(os.Args[2:])
	case "mount":
		err = mount(os.Args[2:])
	default:
		usage()
	}
	if errors.Is(err, syscall.ENOSPC) {
		fmt.Fprintln(os.Stderr, "paddock-idmap: user.max_user_namespaces refused a new user namespace:", err)
		os.Exit(exitLimit)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "paddock-idmap:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: paddock-idmap probe [--limit N]\n       paddock-idmap mount --from DIR --to DIR --map VHOST_UID:OWNER_UID [--limit N]")
	os.Exit(2)
}

// probe creates an unmapped user namespace and lets it go.
func probe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	limit := fs.Int("limit", -1, "user.max_user_namespaces while the namespace is created; -1 leaves it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fd, err := userns(nil, *limit)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func mount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ExitOnError)
	from := fs.String("from", "", "vhost tree to mount")
	to := fs.String("to", "", "existing directory to mount it on")
	mapping := fs.String("map", "", "VHOST_UID:OWNER_UID")
	limit := fs.Int("limit", -1, "user.max_user_namespaces while the namespace is created; -1 leaves it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := parseMap(*mapping)
	if err != nil || *from == "" || *to == "" {
		usage()
	}
	ns, err := userns(&m, *limit)
	if err != nil {
		return err
	}
	defer unix.Close(ns)

	// OPEN_TREE_CLOEXEC is O_CLOEXEC; x/sys has no name for it.
	tree, err := unix.OpenTree(unix.AT_FDCWD, *from, unix.OPEN_TREE_CLONE|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("open_tree %s: %w", *from, err)
	}
	defer unix.Close(tree)
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(ns)} // #nosec G115 -- a file descriptor is never negative.
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &attr); err != nil {
		return fmt.Errorf("mount_setattr: %w", err)
	}
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, *to, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount to %s: %w", *to, err)
	}
	return nil
}

func parseMap(s string) (idMap, error) {
	in, out, ok := strings.Cut(s, ":")
	if !ok {
		return idMap{}, errors.New("map must be VHOST_UID:OWNER_UID")
	}
	a, err := strconv.Atoi(in)
	if err != nil {
		return idMap{}, err
	}
	b, err := strconv.Atoi(out)
	if err != nil {
		return idMap{}, err
	}
	return idMap{inside: a, outside: b}, nil
}

// userns returns an open handle on a new user namespace with m as its uid and gid map. Go
// cannot unshare a user namespace in its own multithreaded process, so a child (cat on a pipe)
// is started in one; the handle keeps the namespace after the child exits.
func userns(m *idMap, limit int) (int, error) {
	if limit >= 0 {
		old, err := os.ReadFile(maxUserNS)
		if err != nil {
			return -1, err
		}
		if err := os.WriteFile(maxUserNS, []byte(strconv.Itoa(limit)), 0o600); err != nil {
			return -1, err
		}
		defer func() {
			if err := os.WriteFile(maxUserNS, old, 0o600); err != nil { // #nosec G703 -- a fixed /proc path.
				fmt.Fprintln(os.Stderr, "paddock-idmap: restoring", maxUserNS+":", err)
			}
		}()
	}
	r, w, err := os.Pipe()
	if err != nil {
		return -1, err
	}
	defer w.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = r.Close()
		return -1, err
	}
	sys := &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
	if m != nil {
		line := []syscall.SysProcIDMap{{ContainerID: m.inside, HostID: m.outside, Size: 1}}
		sys.UidMappings, sys.GidMappings = line, line
	}
	p, err := os.StartProcess("/usr/bin/cat", []string{"cat"}, &os.ProcAttr{Files: []*os.File{r, null, os.Stderr}, Sys: sys})
	_ = r.Close()
	_ = null.Close()
	if err != nil {
		return -1, fmt.Errorf("creating a user namespace: %w", err)
	}
	fd, openErr := unix.Open(fmt.Sprintf("/proc/%d/ns/user", p.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	_ = w.Close()
	if _, err := p.Wait(); err != nil && openErr == nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if openErr != nil {
		return -1, fmt.Errorf("opening the namespace: %w", openErr)
	}
	return fd, nil
}
