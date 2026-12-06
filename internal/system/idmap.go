package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// IDMount is one ID-mapped mount (§19.2): Source seen at Target with Inside, the vhost's UID
// and GID, shown as Outside, the owner account's.
type IDMount struct {
	Source, Target  string
	Inside, Outside int
	// Limit is user.max_user_namespaces while the mount's namespace is created: the namespaces
	// still alive plus one.
	Limit int
}

// IDMapper makes ID-mapped mounts with a short user namespace window. EL9's util-linux cannot,
// so it calls open_tree, mount_setattr and move_mount itself.
type IDMapper struct {
	// Sysctl is user.max_user_namespaces' file; empty means /proc/sys/user/max_user_namespaces.
	Sysctl string
	// Retry is how long a window refused by the limit is retried; zero means 5 s. The kernel
	// frees a released namespace from a workqueue, so it counts for a moment after its last use.
	Retry time.Duration
}

const (
	maxUserNamespaces = "/proc/sys/user/max_user_namespaces"
	defaultRetry      = 5 * time.Second
	retryEvery        = 250 * time.Millisecond
	// holder runs in the new namespace until its stdin closes; the agent keeps the namespace
	// through /proc/<pid>/ns/user.
	holder = "/usr/bin/cat"
)

// Mount makes m. The limit is raised only while the namespace is created and is set back to 0
// whatever happens.
func (x IDMapper) Mount(ctx context.Context, m IDMount) error {
	if m.Limit < 1 || m.Inside < 1 || m.Outside < 1 {
		return fmt.Errorf("id-mapped mount of %s: invalid limit or IDs", m.Source)
	}
	// OPEN_TREE_CLOEXEC is O_CLOEXEC; x/sys has no name for it.
	tree, err := unix.OpenTree(unix.AT_FDCWD, m.Source, unix.OPEN_TREE_CLONE|unix.O_CLOEXEC|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return fmt.Errorf("open_tree %s: %w", m.Source, err)
	}
	defer unix.Close(tree)
	ns, err := x.userNamespace(ctx, m)
	if err != nil {
		return err
	}
	defer unix.Close(ns)
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(ns)} // #nosec G115 -- a file descriptor is never negative.
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &attr); err != nil {
		return fmt.Errorf("mount_setattr on %s: %w", m.Source, err)
	}
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, m.Target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount to %s: %w", m.Target, err)
	}
	return nil
}

// Bind mounts source at target as it is, with no ID map and without following a symlink.
func (IDMapper) Bind(source, target string) error {
	tree, err := unix.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.O_CLOEXEC|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return fmt.Errorf("open_tree %s: %w", source, err)
	}
	defer unix.Close(tree)
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount to %s: %w", target, err)
	}
	return nil
}

// Reset sets the limit to 0, for an agent that stopped while a window was open.
func (x IDMapper) Reset() error {
	return os.WriteFile(x.sysctl(), []byte("0"), 0o600)
}

func (x IDMapper) sysctl() string {
	if x.Sysctl == "" {
		return maxUserNamespaces
	}
	return x.Sysctl
}

// Unmount detaches the mount at target without following a symlink there.
func (IDMapper) Unmount(target string) error {
	if err := unix.Unmount(target, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil {
		return fmt.Errorf("unmount %s: %w", target, err)
	}
	return nil
}

// userNamespace returns a handle on a new user namespace mapping m.Inside to m.Outside, retrying
// while the limit refuses it. Go cannot unshare a user namespace in its multithreaded process,
// so a holder child is started in one.
func (x IDMapper) userNamespace(ctx context.Context, m IDMount) (int, error) {
	retry := x.Retry
	if retry == 0 {
		retry = defaultRetry
	}
	deadline := time.Now().Add(retry)
	for {
		fd, err := x.window(m)
		if !errors.Is(err, syscall.ENOSPC) || time.Now().After(deadline) {
			return fd, err
		}
		select {
		case <-ctx.Done():
			return -1, ctx.Err()
		case <-time.After(retryEvery):
		}
	}
}

// window opens the limit to m.Limit, creates the namespace and closes the limit again.
func (x IDMapper) window(m IDMount) (int, error) {
	if err := os.WriteFile(x.sysctl(), []byte(strconv.Itoa(m.Limit)), 0o600); err != nil {
		return -1, err
	}
	p, stdin, startErr := startHolder(m)
	if err := x.Reset(); err != nil && startErr == nil {
		startErr = fmt.Errorf("closing %s: %w", x.sysctl(), err)
	}
	if p == nil {
		return -1, startErr
	}
	fd, openErr := unix.Open(fmt.Sprintf("/proc/%d/ns/user", p.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	_ = stdin.Close()
	_, waitErr := p.Wait()
	switch {
	case startErr != nil, openErr != nil, waitErr != nil:
		if openErr == nil {
			_ = unix.Close(fd)
		}
		return -1, errors.Join(startErr, openErr, waitErr)
	}
	return fd, nil
}

func startHolder(m IDMount) (*os.Process, *os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = w.Close()
		return nil, nil, err
	}
	defer null.Close()
	line := []syscall.SysProcIDMap{{ContainerID: m.Inside, HostID: m.Outside, Size: 1}}
	p, err := os.StartProcess(holder, []string{"cat"}, &os.ProcAttr{
		Env:   []string{},
		Files: []*os.File{r, null, null},
		Sys:   &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: line, GidMappings: line},
	})
	if err != nil {
		_ = w.Close()
		return nil, nil, fmt.Errorf("creating a user namespace: %w", err)
	}
	return p, w, nil
}
