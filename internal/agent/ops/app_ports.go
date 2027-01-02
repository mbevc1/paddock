package ops

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const (
	semanage = "/usr/sbin/semanage"
	// appPortType is the SELinux type of app vhosts' ports, which deploy/selinux/paddock.cil
	// lets the front Apache connect to and no web PHP open.
	appPortType = "paddock_app_port_t"
	// selinuxEnforce exists only on a host with SELinux on.
	selinuxEnforce = "/sys/fs/selinux/enforce"
)

// syncAppPorts has the firewall and SELinux guard exactly the ports of the app vhosts in
// state.db. The caller holds h.mu.
func syncAppPorts(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	return errors.Join(reconcileFirewall(ctx, store, h, res), reconcileAppPortLabels(ctx, store, h, res))
}

// reconcileAppPortLabels gives the app vhosts' ports appPortType and takes it off every other
// port. The caller holds h.mu.
func reconcileAppPortLabels(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	if _, err := os.Stat(h.FS.hostPath(selinuxEnforce)); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	apps, err := store.AppPorts(ctx)
	if err != nil {
		return err
	}
	out, err := h.Run.Run(ctx, []string{semanage, "port", "-l", "-C", "-n"}, system.Opts{})
	if err != nil {
		return h.applyFailed("listing SELinux port labels", err)
	}
	labeled := labeledPorts(out.Stdout)
	for _, a := range apps {
		if i := slices.Index(labeled, a.Port); i >= 0 {
			labeled = slices.Delete(labeled, i, i+1)
			continue
		}
		port := strconv.Itoa(a.Port)
		// Older semanage refuses to add a port the base policy names, such as 8000, and newer
		// ones change it.
		if h.run(ctx, semanage, "port", "-a", "-t", appPortType, "-p", "tcp", port) != nil {
			if err := h.run(ctx, semanage, "port", "-m", "-t", appPortType, "-p", "tcp", port); err != nil {
				return h.applyFailed("labeling port "+port, err)
			}
		}
		res.Changed = append(res.Changed, "SELinux label of port "+port)
	}
	for _, p := range labeled {
		port := strconv.Itoa(p)
		if err := h.run(ctx, semanage, "port", "-d", "-p", "tcp", port); err != nil {
			return h.applyFailed("removing the label of port "+port, err)
		}
		res.Changed = append(res.Changed, "SELinux label of port "+port)
	}
	return nil
}

// labeledPorts reads the TCP ports of appPortType from semanage port -l, whose lines read
// "paddock_app_port_t   tcp   8000, 9000".
func labeledPorts(out []byte) []int {
	var ports []int
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(f) < 3 || f[0] != appPortType || f[1] != "tcp" {
			continue
		}
		for _, p := range f[2:] {
			if n, err := strconv.Atoi(p); err == nil {
				ports = append(ports, n)
			}
		}
	}
	return ports
}

// listener is a socket listening for TCP on some port: the user it belongs to, and whether a
// connection to 127.0.0.1 reaches it.
type listener struct {
	uid      int
	loopback bool
}

// loopbackAddrs are 0.0.0.0, 127.0.0.1, :: and ::ffff:127.0.0.1 as /proc/net prints them on a
// little-endian machine.
var loopbackAddrs = []string{"00000000", "0100007F", "00000000000000000000000000000000", "0000000000000000FFFF00000100007F"}

// listeners returns the sockets listening on port.
func (h *Host) listeners(port int) ([]listener, error) {
	var out []listener
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		data, err := h.proc(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for line := range bytes.Lines(data) {
			// Fields: number, local address, remote address, state, queues, timer, retransmits, uid.
			f := strings.Fields(string(line))
			const listening = "0A"
			if len(f) < 8 || f[3] != listening {
				continue
			}
			addr, hex, _ := strings.Cut(f[1], ":")
			p, err := strconv.ParseInt(hex, 16, 32)
			uid, uerr := strconv.Atoi(f[7])
			if err != nil || uerr != nil || int(p) != port {
				continue
			}
			out = append(out, listener{uid: uid, loopback: slices.Contains(loopbackAddrs, addr)})
		}
	}
	return out, nil
}

// noUser is the uid to give portFree when no listener is the caller's own.
const noUser = -1

// portFree refuses a port that a program other than uid's listens on.
func (h *Host) portFree(port, uid int) error {
	ls, err := h.listeners(port)
	if err != nil {
		return h.applyFailed("reading the open ports", err)
	}
	if slices.ContainsFunc(ls, func(l listener) bool { return l.uid != uid }) {
		return api.Errorf(api.CodeConflict, "another program on this server already listens on port %d", port)
	}
	return nil
}
