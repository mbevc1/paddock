package ops

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	setsebool = "/usr/sbin/setsebool"
	// sendmailBoolean holds httpd_can_sendmail's current value as "<current> <pending>".
	sendmailBoolean = "/sys/fs/selinux/booleans/httpd_can_sendmail"
)

// MailPortsView is whether sites' PHP may reach outside mail services: the setting, whether
// the host has SELinux, and what httpd_can_sendmail is now.
type MailPortsView struct {
	Enabled bool `json:"enabled"`
	SELinux bool `json:"selinux"`
	Current bool `json:"current"`
}

// MailPortsArgs are the arguments of mail.ports.set.
type MailPortsArgs struct {
	Enabled bool `json:"enabled"`
}

func registerMailPorts(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "mail.ports.get", Class: agent.ClassOwner, Collab: agent.CollabNo, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		if c.Actor != nil && c.Actor.Role != api.RoleAdmin {
			return nil, api.Errorf(api.CodeForbidden, "only an admin sees the mail ports setting")
		}
		on, err := store.SitesMailPorts(ctx)
		if err != nil {
			return nil, err
		}
		current, present, err := sendmailState(h)
		return MailPortsView{Enabled: on, SELinux: present, Current: current}, err
	}})
	r.Register(agent.Op{Name: "mail.ports.set", Class: agent.ClassAdmin, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[MailPortsArgs](c)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if err := store.SetSitesMailPorts(ctx, args.Enabled); err != nil {
			return nil, err
		}
		res := &ReconcileResult{}
		return nil, errors.Join(reconcileSendmail(ctx, store, h, res), reconcileFirewall(ctx, store, h, res))
	}})
}

// sendmailState reads httpd_can_sendmail's current value; present is false without SELinux.
func sendmailState(h *Host) (on, present bool, err error) {
	data, err := os.ReadFile(h.FS.hostPath(sendmailBoolean))
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return strings.HasPrefix(string(data), "1"), true, nil
}

// reconcileSendmail sets httpd_can_sendmail, which lets PHP in httpd_t reach mail ports, to the
// admins' setting: on, sites can use outside mail services on 465 and 587, while Paddock's
// firewall still refuses 25. It sets the boolean only when it differs, since setsebool -P
// rebuilds the policy. The caller holds h.mu.
func reconcileSendmail(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	want, err := store.SitesMailPorts(ctx)
	if err != nil {
		return err
	}
	current, present, err := sendmailState(h)
	if err != nil || !present || current == want {
		return err
	}
	value := "off"
	if want {
		value = "on"
	}
	if err := h.run(ctx, setsebool, "-P", "httpd_can_sendmail", value); err != nil {
		return h.applyFailed("turning SELinux boolean httpd_can_sendmail "+value, err)
	}
	res.Changed = append(res.Changed, "SELinux boolean httpd_can_sendmail "+value)
	return nil
}
