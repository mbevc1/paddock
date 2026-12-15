package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	usermod  = "/usr/sbin/usermod"
	chpasswd = "/usr/sbin/chpasswd" // #nosec G101 -- a program path, not a credential.
	pkill    = "/usr/bin/pkill"
	// pkillNoMatch is pkill's exit code when no process matched.
	pkillNoMatch = 1
	// sshdProcs names a login's processes: OpenSSH 9.8 and later run each in sshd-session.
	sshdProcs = "sshd|sshd-session"
	// lockedGroup is refused by sshd's DenyGroups: a disabled owner's SFTP accounts are in it.
	lockedGroup = "paddock-locked"
)

// accessGroups lists an SFTP account's supplementary groups.
func accessGroups(locked bool) string {
	if locked {
		return "paddock-sftp," + lockedGroup
	}
	return "paddock-sftp"
}

// AccessCreateArgs are the arguments of access.create. The SFTP account is named after the
// vhost: sshd chroots it to /srv/jail/<account> (§7.5), so each vhost has at most one.
type AccessCreateArgs struct {
	VhostID  string   `json:"vhost_id"`
	Password string   `json:"password,omitempty"`
	Keys     []string `json:"keys,omitempty"`
}

// AccessPasswordArgs are the arguments of access.password: a vhost's SFTP account and its new
// password.
type AccessPasswordArgs struct {
	VhostID  string `json:"vhost_id"`
	Password string `json:"password"`
}

// AccessKeyArgs are the arguments of access.key.add and access.key.remove.
type AccessKeyArgs struct {
	Account   string `json:"account"`
	PublicKey string `json:"public_key"`
}

// AccessKeyResult identifies a key by its fingerprint.
type AccessKeyResult struct {
	Fingerprint string `json:"fingerprint"`
}

// HostKeyView is one of the server's SSH host keys, which SFTP clients ask users to confirm.
type HostKeyView struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// sshHostKeys reads the public halves of sshd's host keys. A file that does not parse is
// skipped rather than failing the page that shows them.
func (h *Host) sshHostKeys() ([]HostKeyView, error) {
	dir := h.SSHDir
	if dir == "" {
		dir = "/etc/ssh"
	}
	paths, err := filepath.Glob(filepath.Join(dir, "ssh_host_*_key.pub"))
	if err != nil {
		return nil, err
	}
	keys := []HostKeyView{}
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- a fixed glob in sshd's own directory.
		if err != nil {
			return nil, err
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			h.logger().Warn("skipping an unreadable SSH host key", "path", p, "err", err)
			continue
		}
		keys = append(keys, HostKeyView{Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub)})
	}
	return keys, nil
}

func registerAccess(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "host.ssh.keys", Class: agent.ClassOwner, Collab: agent.CollabAny, Read: true,
		Handler: func(context.Context, *agent.Call) (any, error) { return h.sshHostKeys() }})
	r.Register(agent.Op{Name: "access.create", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[AccessCreateArgs](c)
			if err != nil {
				return nil, err
			}
			return nil, createAccess(ctx, store, h, c.Actor, args)
		}})
	r.Register(agent.Op{Name: "access.delete", Class: agent.ClassOwner, Collab: agent.CollabNo, Long: true,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[VhostIDArgs](c)
			if err != nil {
				return nil, err
			}
			return nil, deleteAccess(ctx, store, h, c.Actor, args.VhostID)
		}})
	r.Register(agent.Op{Name: "access.password", Class: agent.ClassOwner, Collab: agent.CollabNo,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[AccessPasswordArgs](c)
			if err != nil {
				return nil, err
			}
			return nil, setAccessPassword(ctx, store, h, c.Actor, args)
		}})
	r.Register(agent.Op{Name: "access.key.add", Class: agent.ClassOwner, Collab: agent.CollabSite,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[AccessKeyArgs](c)
			if err != nil {
				return nil, err
			}
			return changeKeys(ctx, store, h, c.Actor, args, true)
		}})
	r.Register(agent.Op{Name: "access.key.remove", Class: agent.ClassOwner, Collab: agent.CollabSite,
		Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[AccessKeyArgs](c)
			if err != nil {
				return nil, err
			}
			return changeKeys(ctx, store, h, c.Actor, args, false)
		}})
}

// canonicalKey validates a key and returns its authorized_keys form and SHA-256 fingerprint.
func canonicalKey(line string) (string, string, error) {
	canon, err := validate.SSHPublicKey(line)
	if err != nil {
		return "", "", invalidArg(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(canon))
	if err != nil {
		return "", "", invalidArg(err)
	}
	return canon, ssh.FingerprintSHA256(pub), nil
}

// writeAuthorizedKeys renders the account's authorized_keys file from state.
func writeAuthorizedKeys(ctx context.Context, store *state.Store, h *Host, v render.Vhost) (*render.Change, error) {
	keys, err := store.ListSSHKeys(ctx, v.ID())
	if err != nil {
		return nil, err
	}
	lines := activeKeys(keys)
	f, err := render.AuthorizedKeys(v, lines)
	if err != nil {
		return nil, err
	}
	change, err := h.Files.Write(f)
	if err != nil {
		return nil, h.applyFailed("writing "+f.Path, err)
	}
	return change, endSessionsIfDropped(ctx, h, change, f.Data, v.UID(), v.ID())
}

// endSessionsIfDropped ends an account's SSH sessions when a write took a key out of its
// authorized_keys: sshd checks keys only at login, and every session runs as the account's one
// UID, so all of them end.
func endSessionsIfDropped(ctx context.Context, h *Host, change *render.Change, data []byte, uid int, account string) error {
	if change == nil || !change.Changed() || !droppedLine(change.Previous(), data) {
		return nil
	}
	return endSessionsOf(ctx, h, uid, account)
}

// droppedLine reports whether a non-empty line of before is missing from after.
func droppedLine(before, after []byte) bool {
	kept := map[string]bool{}
	for line := range strings.Lines(string(after)) {
		kept[strings.TrimSpace(line)] = true
	}
	for line := range strings.Lines(string(before)) {
		if l := strings.TrimSpace(line); l != "" && !kept[l] {
			return true
		}
	}
	return false
}

func createAccess(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args AccessCreateArgs) error {
	if args.Password == "" && len(args.Keys) == 0 {
		return api.Errorf(api.CodeInvalidArgument, "give a password, keys, or both")
	}
	if args.Password != "" {
		if err := validate.AccessPassword(args.Password); err != nil {
			return invalidArg(err)
		}
	}
	type key struct{ line, fp string }
	keys := make([]key, 0, len(args.Keys))
	for _, k := range args.Keys {
		line, fp, err := canonicalKey(k)
		if err != nil {
			return err
		}
		keys = append(keys, key{line, fp})
	}

	sv, err := usableFiles(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	if err := store.CreateAccessAccount(ctx, sv.N, sv.ID); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return api.Errorf(api.CodeConflict, "vhost %s already has an access account", sv.ID)
		}
		return err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return store.DeleteAccessAccount(ctx, sv.ID) })
	fail := func(err error) error {
		undo.run(ctx)
		return err
	}

	for _, k := range keys {
		if err := store.AddSSHKey(ctx, sv.ID, k.line, k.fp, 0); err != nil && !errors.Is(err, state.ErrConflict) {
			return fail(err)
		}
	}
	defer func() {
		for _, k := range keys {
			keyAddedEvent(ctx, store, h, sv, k.fp)
		}
	}()
	change, err := writeAuthorizedKeys(ctx, store, h, v)
	if err != nil {
		return fail(err)
	}
	undo.add(func(context.Context) error { return change.Restore() })

	undo.add(func(ctx context.Context) error {
		return h.run(ctx, usermod, "-s", "/sbin/nologin", "-G", "", "-L", sv.ID)
	})
	owner, err := store.GetOwner(ctx, sv.OwnerID)
	if err != nil {
		return fail(err)
	}
	if err := h.run(ctx, usermod, "-s", "/sbin/nologin", "-G", accessGroups(owner.Disabled), sv.ID); err != nil {
		return fail(h.applyFailed("enabling login for "+sv.ID, err))
	}
	if args.Password != "" {
		if err := setPassword(ctx, h, sv.ID, args.Password); err != nil {
			return fail(err)
		}
	}
	return nil
}

// setAccessPassword sets the SFTP account's password, which also enables password logins for an
// account that had only keys. The password reaches chpasswd on stdin only.
func setAccessPassword(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args AccessPasswordArgs) error {
	if err := validate.AccessPassword(args.Password); err != nil {
		return invalidArg(err)
	}
	sv, err := usableFiles(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	acct, err := store.AccessAccountOf(ctx, sv.N)
	if errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "vhost %s has no SFTP account", sv.ID)
	}
	if err != nil {
		return err
	}
	return setPassword(ctx, h, acct.Name, args.Password)
}

func deleteAccess(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) error {
	sv, err := usableFiles(ctx, store, h, actor, vhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	acct, err := store.AccessAccountOf(ctx, sv.N)
	if errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "vhost %s has no access account", sv.ID)
	}
	if err != nil {
		return err
	}
	return teardownAccess(ctx, store, h, sv, acct)
}

// teardownAccess locks the account, ends its SSH sessions, and removes its keys. Every step
// accepts work already done.
func teardownAccess(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, acct state.AccessAccount) error {
	if err := h.run(ctx, usermod, "-s", "/sbin/nologin", "-G", "", "-L", sv.ID); err != nil {
		return h.applyFailed("locking "+sv.ID, err)
	}
	if err := endSSHSessions(ctx, h, sv); err != nil {
		return err
	}
	if _, err := h.Files.Remove("/etc/ssh/authorized_keys/" + sv.ID); err != nil {
		return h.applyFailed("removing the authorized keys of "+sv.ID, err)
	}
	return store.DeleteAccessAccount(ctx, acct.Name)
}

func changeKeys(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args AccessKeyArgs, add bool) (any, error) {
	line, fp, err := canonicalKey(args.PublicKey)
	if err != nil {
		return nil, err
	}
	sv, err := usableFiles(ctx, store, h, actor, args.Account)
	if err != nil {
		return nil, err
	}
	defer h.mu.Unlock()
	if _, err := store.AccessAccountOf(ctx, sv.N); err != nil {
		return nil, api.Errorf(api.CodeNotFound, "account %s not found", args.Account)
	}
	collab, err := collaborator(ctx, store, actor)
	if err != nil {
		return nil, err
	}
	// A collaborator's keys are theirs alone, so they go when the collaborator does.
	var addedBy int64
	if add {
		addedBy = collab
	} else if addedBy, err = store.SSHKeyAddedBy(ctx, sv.ID, fp); errors.Is(err, state.ErrNotFound) {
		return nil, api.Errorf(api.CodeNotFound, "key %s is not authorized", fp)
	} else if err != nil {
		return nil, err
	} else if collab != 0 && addedBy != collab {
		return nil, api.Errorf(api.CodeForbidden, "collaborators remove only keys they added")
	}
	if add {
		err = store.AddSSHKey(ctx, sv.ID, line, fp, addedBy)
		if errors.Is(err, state.ErrConflict) {
			return nil, api.Errorf(api.CodeConflict, "key %s is already authorized", fp)
		}
	} else {
		err = store.RemoveSSHKey(ctx, sv.ID, fp)
		if errors.Is(err, state.ErrNotFound) {
			return nil, api.Errorf(api.CodeNotFound, "key %s is not authorized", fp)
		}
	}
	if err != nil {
		return nil, err
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return nil, err
	}
	if _, err := writeAuthorizedKeys(ctx, store, h, v); err != nil {
		var undoErr error
		if add {
			undoErr = store.RemoveSSHKey(ctx, sv.ID, fp)
		} else {
			undoErr = store.AddSSHKey(ctx, sv.ID, line, fp, addedBy)
		}
		if undoErr != nil {
			h.logger().Error("restoring the key list failed", "err", undoErr)
		}
		return nil, err
	}
	if add {
		keyAddedEvent(ctx, store, h, sv, fp)
	}
	return AccessKeyResult{Fingerprint: fp}, nil
}

// keyAddedEvent tells the owner a key can now log in (§11.5); only a stored account counts.
func keyAddedEvent(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, fp string) {
	if _, err := store.AccessAccountOf(ctx, sv.N); err != nil {
		return
	}
	if _, err := store.AppendEvent(ctx, state.Event{Kind: state.EventSSHKeyAdded, OwnerID: sv.OwnerID, VhostN: sv.N,
		Message: "SSH key " + fp + " added to " + sv.ID}); err != nil {
		h.logger().Error("event write failed", "err", err)
	}
}

// endSSHSessions ends the vhost user's SSH logins. Sessions run as the vhost UID like FPM and
// Apache, so only sshd processes are ended.
func endSSHSessions(ctx context.Context, h *Host, sv state.Vhost) error {
	return endSessionsOf(ctx, h, sv.UID, sv.ID)
}

// endSessionsOf ends the SSH logins of the account with this UID.
func endSessionsOf(ctx context.Context, h *Host, uid int, account string) error {
	if err := h.run(ctx, pkill, "--uid", strconv.Itoa(uid), "--exact", sshdProcs); err != nil && exitCode(err) != pkillNoMatch {
		return h.applyFailed("ending SSH sessions of "+account, err)
	}
	return nil
}

// activeKeys returns the authorized_keys lines of the keys that work: a disabled
// collaborator's keys are left out until they are enabled again.
func activeKeys(keys []state.SSHKey) []string {
	lines := []string{}
	for _, k := range keys {
		if k.Active {
			lines = append(lines, k.PublicKey)
		}
	}
	return lines
}
