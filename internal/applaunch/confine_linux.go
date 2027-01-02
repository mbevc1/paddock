// Package applaunch starts an app vhost's program (§22) confined to its own port, and checks
// that the server can run one.
package applaunch

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock's interface for TCP, in Linux 6.7 and EL9's kernel (Linux include/uapi/linux/landlock.h).
const (
	landlockNetABI         = 4
	landlockRuleNetPort    = 2
	landlockRulesetNetSize = 16
)

type landlockRuleset struct{ accessFS, accessNet uint64 }

type landlockPortRule struct{ allowed, port uint64 }

var errNoLandlock = errors.New("this kernel cannot confine a program to one port (Landlock network rules); update the kernel")

// Run replaces this process with the program argv[0], which may listen on no TCP port but port.
// Another app vhost's program could otherwise take a port while the program it belongs to is
// down. It returns only on failure, and then the calling thread stays confined.
func Run(port int, argv, env []string) error {
	if len(argv) == 0 {
		return errors.New("no program given")
	}
	// Landlock and seccomp confine the calling thread, and exec keeps that thread alone.
	runtime.LockOSThread()
	if err := confine(port); err != nil {
		return err
	}
	return &os.PathError{Op: "start", Path: argv[0], Err: syscall.Exec(argv[0], argv, env)} // #nosec G204 G702 -- running the vhost's program as its user is the purpose.
}

func confine(port int) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("setting no_new_privs: %w", err)
	}
	if err := onlyPort(port); err != nil {
		return err
	}
	return filterSockets()
}

// landlockABI returns the kernel's Landlock version, or 0 without Landlock.
func landlockABI() int {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// onlyPort has Landlock refuse this thread every TCP bind but to port. Listening without a bind
// still works, on a port the kernel picks at 32768 or above, which no app vhost may have.
func onlyPort(port int) error {
	if landlockABI() < landlockNetABI {
		return errNoLandlock
	}
	rules := landlockRuleset{accessNet: unix.LANDLOCK_ACCESS_NET_BIND_TCP}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&rules)), landlockRulesetNetSize, 0) // #nosec G103 -- the kernel reads the struct.
	if errno != 0 {
		return fmt.Errorf("creating the port rules: %w", errno)
	}
	defer func() { _ = unix.Close(int(fd)) }()
	rule := landlockPortRule{allowed: unix.LANDLOCK_ACCESS_NET_BIND_TCP, port: uint64(port)}                                                    // #nosec G115 -- callers validate the port.
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, landlockRuleNetPort, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 { // #nosec G103 -- the kernel reads the struct.
		return fmt.Errorf("adding the port rule: %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("applying the port rules: %w", errno)
	}
	return nil
}

var auditArch = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}

// Offsets in struct seccomp_data, and the lowest protocol number of TCP's stand-ins: MPTCP is
// 262 and SMC 256, and a plain socket uses 0 or an IP protocol below 256.
const (
	seccompNR        = 0
	seccompArch      = 4
	seccompSocketArg = 32
	firstStandIn     = 256
	x32Bit           = 0x40000000
)

// filterSockets refuses sockets that answer TCP clients but that Landlock's TCP rules may not
// cover: MPTCP and SMC ones. io_uring is refused since it opens sockets unseen by the filter.
func filterSockets() error {
	arch, ok := auditArch[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("app vhosts do not run on %s", runtime.GOARCH)
	}
	refuse := func(e syscall.Errno) uint32 { return unix.SECCOMP_RET_ERRNO | uint32(e) } // #nosec G115 -- error numbers are small.
	load := func(off uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
	}
	jump := func(op uint16, k uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_K | op, Jt: yes, Jf: no, K: k}
	}
	ret := func(k uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k} }
	prog := []unix.SockFilter{
		load(seccompArch),
		jump(unix.BPF_JEQ, arch, 0, 6),
		load(seccompNR),
		jump(unix.BPF_JGE, x32Bit, 4, 0),
		jump(unix.BPF_JEQ, unix.SYS_IO_URING_SETUP, 3, 0),
		jump(unix.BPF_JEQ, unix.SYS_SOCKET, 0, 3),
		load(seccompSocketArg),
		jump(unix.BPF_JGE, firstStandIn, 2, 1),
		ret(refuse(unix.ENOSYS)),
		ret(unix.SECCOMP_RET_ALLOW),
		ret(refuse(unix.EPROTONOSUPPORT)),
	}
	f := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}                                                                            // #nosec G115 -- a fixed, short program.
	if _, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&f))); errno != 0 { // #nosec G103 -- the kernel reads the struct.
		return fmt.Errorf("filtering sockets: %w", errno)
	}
	runtime.KeepAlive(prog)
	return nil
}
