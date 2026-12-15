package ops

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

// usermodNoSuchUser is usermod's exit code when the user does not exist.
const usermodNoSuchUser = 6

// OwnerAccountArgs name an owner and, on create, the account's first password and keys. Root
// names the owner by Owner; the panel by OwnerID, which an owner can only set to its own.
type OwnerAccountArgs struct {
	Owner    string   `json:"owner,omitempty"`
	OwnerID  int64    `json:"owner_id,omitempty"`
	Password string   `json:"password,omitempty"`
	Keys     []string `json:"keys,omitempty"`
}

// OwnerAccountKeyArgs are the arguments of owner.account.key.add and owner.account.key.remove.
type OwnerAccountKeyArgs struct {
	OwnerID   int64  `json:"owner_id"`
	PublicKey string `json:"public_key"`
}

// OwnerAccountView is an owner's SFTP account (§19.1).
type OwnerAccountView struct {
	Owner   string `json:"owner"`
	OwnerID int64  `json:"owner_id"`
	Account string `json:"account"`
	UID     int    `json:"uid"`
	Keys    int    `json:"keys"`
}

// OwnerAccountDetail is what the Account page shows: the account, which need not exist yet,
// its keys and the folders its jail holds.
type OwnerAccountDetail struct {
	Account string    `json:"account"`
	Exists  bool      `json:"exists"`
	Keys    []KeyView `json:"keys"`
	Folders []string  `json:"folders"`
	Library bool      `json:"library"`
	// LibraryReaders are the primary domains of the vhosts that read the library.
	LibraryReaders []string `json:"library_readers"`
}

// registerOwnerAccounts adds the owner.account operations. Create and delete serve the root CLI
// as well.
func registerOwnerAccounts(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.account.get", Class: agent.ClassOwner, Collab: agent.CollabNo, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return getOwnerAccount(ctx, store, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.account.create", Class: agent.ClassOwner, Collab: agent.CollabNo, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return createOwnerAccount(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.account.delete", Class: agent.ClassOwner, Collab: agent.CollabNo, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteOwnerAccount(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.account.password", Class: agent.ClassOwner, Collab: agent.CollabNo, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setOwnerAccountPassword(ctx, store, h, c.Actor, args)
	}})
	for _, add := range []bool{true, false} {
		name := "owner.account.key.remove"
		if add {
			name = "owner.account.key.add"
		}
		r.Register(agent.Op{Name: name, Class: agent.ClassOwner, Collab: agent.CollabNo, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
			args, err := agent.DecodeArgs[OwnerAccountKeyArgs](c)
			if err != nil {
				return nil, err
			}
			return changeOwnerAccountKeys(ctx, store, h, c.Actor, args, add)
		}})
	}
}

func ownerNamed(ctx context.Context, store *state.Store, name string) (state.Owner, error) {
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return state.Owner{}, err
	}
	i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.Name == name })
	if i < 0 {
		return state.Owner{}, api.Errorf(api.CodeNotFound, "owner %q not found", name)
	}
	return owners[i], nil
}

// accountOwner returns the owner whose account a call is about, with the account's name and
// UID. Only root names an owner; an owner reaches only its own account.
func accountOwner(ctx context.Context, store *state.Store, actor *api.Actor, name string, id int64) (state.Owner, string, int, error) {
	var o state.Owner
	var err error
	switch {
	case actor == nil && name != "":
		o, err = ownerNamed(ctx, store, name)
	case name != "":
		return state.Owner{}, "", 0, api.Errorf(api.CodeInvalidArgument, "name the owner by owner_id")
	default:
		if err := checkOwnerID(id); err != nil {
			return state.Owner{}, "", 0, err
		}
		if actor != nil {
			if err := scopeOwner(actor, id); err != nil {
				return state.Owner{}, "", 0, err
			}
		}
		o, err = store.GetOwner(ctx, id)
		if errors.Is(err, state.ErrNotFound) {
			err = api.Errorf(api.CodeNotFound, "owner %d not found", id)
		}
	}
	if err != nil {
		return state.Owner{}, "", 0, err
	}
	account, uid, err := validate.OwnerAccount(o.ID)
	if err != nil {
		return state.Owner{}, "", 0, invalidArg(err)
	}
	return o, account, uid, nil
}

// getOwnerAccount describes the owner's account, or the one it would get.
func getOwnerAccount(ctx context.Context, store *state.Store, actor *api.Actor, args OwnerAccountArgs) (OwnerAccountDetail, error) {
	o, account, _, err := accountOwner(ctx, store, actor, args.Owner, args.OwnerID)
	if err != nil {
		return OwnerAccountDetail{}, err
	}
	d := OwnerAccountDetail{Account: account, Keys: []KeyView{}, Folders: []string{}, LibraryReaders: []string{}}
	if _, err := store.GetOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrNotFound) {
		return d, nil
	} else if err != nil {
		return OwnerAccountDetail{}, err
	}
	d.Exists = true
	keys, err := store.ListOwnerAccountKeys(ctx, o.ID)
	if err != nil {
		return OwnerAccountDetail{}, err
	}
	for _, k := range keys {
		d.Keys = append(d.Keys, KeyView{Fingerprint: k.Fingerprint, PublicKey: k.PublicKey})
	}
	vhosts, err := store.ListVhosts(ctx, o.ID)
	if err != nil {
		return OwnerAccountDetail{}, err
	}
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended || sv.IsRedirect() {
			continue
		}
		v, err := renderedVhost(ctx, store, sv)
		if err != nil {
			return OwnerAccountDetail{}, err
		}
		d.Folders = append(d.Folders, v.Primary())
		if sv.Library {
			d.LibraryReaders = append(d.LibraryReaders, v.Primary())
		}
	}
	slices.Sort(d.LibraryReaders)
	slices.Sort(d.Folders)
	if d.Library, err = store.HasOwnerLibrary(ctx, o.ID); err != nil {
		return OwnerAccountDetail{}, err
	}
	return d, nil
}

// createOwnerAccount adds the owner's Linux user in paddock-sftp, locked when the owner is
// disabled, its jail with the owner's vhosts mounted (§19.2), password, keys and login slice.
// Every step is undone on failure. The panel must give a password or a key; root may give
// neither and add keys later.
func createOwnerAccount(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args OwnerAccountArgs) (OwnerAccountView, error) {
	if actor != nil && args.Password == "" && len(args.Keys) == 0 {
		return OwnerAccountView{}, api.Errorf(api.CodeInvalidArgument, "give a password, keys, or both")
	}
	if args.Password != "" {
		if err := validate.AccessPassword(args.Password); err != nil {
			return OwnerAccountView{}, invalidArg(err)
		}
	}
	type key struct{ line, fp string }
	keys := make([]key, 0, len(args.Keys))
	for _, k := range args.Keys {
		line, fp, err := canonicalKey(k)
		if err != nil {
			return OwnerAccountView{}, err
		}
		keys = append(keys, key{line, fp})
	}
	o, name, uid, err := accountOwner(ctx, store, actor, args.Owner, args.OwnerID)
	if err != nil {
		return OwnerAccountView{}, err
	}
	limits, err := store.GetLimits(ctx, o.ID)
	if err != nil {
		return OwnerAccountView{}, err
	}
	l, err := render.NewLimits(o.ID, limits.MemoryMaxMB, limits.CPUQuotaPct, limits.TasksMax)
	if err != nil {
		return OwnerAccountView{}, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if err := store.CreateOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrConflict) {
		return OwnerAccountView{}, api.Errorf(api.CodeConflict, "owner %q already has an SFTP account", o.Name)
	} else if err != nil {
		return OwnerAccountView{}, err
	}
	undo := &rollback{h: h}
	undo.add(func(ctx context.Context) error { return store.DeleteOwnerAccount(ctx, o.ID) })
	fail := func(err error) (OwnerAccountView, error) {
		undo.run(ctx)
		return OwnerAccountView{}, err
	}
	step := func(what string, argv ...string) error {
		if err := h.run(ctx, argv...); err != nil {
			return h.applyFailed(what, err)
		}
		return nil
	}

	lines := make([]string, len(keys))
	for i, k := range keys {
		if err := store.AddOwnerAccountKey(ctx, o.ID, k.line, k.fp); err != nil && !errors.Is(err, state.ErrConflict) {
			return fail(err)
		}
		lines[i] = k.line
	}

	id := strconv.Itoa(uid)
	if err := step("creating group "+name, groupadd, "-g", id, name); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, groupdel, name); err != nil && exitCode(err) != groupdelNoSuchGrp {
			return err
		}
		return nil
	})
	// No subordinate ID ranges: they would overlap vhost and owner IDs.
	if err := step("creating user "+name, useradd, "-u", id, "-g", id, "-G", accessGroups(o.Disabled), "-M",
		"-d", BaseJail+"/"+name, "-s", "/sbin/nologin", "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0", name); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		if err := h.run(ctx, userdel, name); err != nil {
			return err
		}
		return h.FS.RemoveTree(BaseMailSpool, name)
	})
	if args.Password != "" {
		if err := setPassword(ctx, h, name, args.Password); err != nil {
			return fail(err)
		}
	}

	if err := h.FS.Mkdir(BaseJail, name, 0o755, 0, 0); err != nil {
		return fail(h.applyFailed("creating the jail", err))
	}
	undo.add(func(context.Context) error { return h.FS.RemoveTree(BaseJail, name) })

	for _, build := range []func() (render.File, error){
		func() (render.File, error) { return render.OwnerAuthorizedKeys(o.ID, lines) },
		func() (render.File, error) { return render.OwnerUserSliceDropIn(l) },
	} {
		f, err := build()
		if err != nil {
			return fail(err)
		}
		change, err := h.Files.Write(f)
		if err != nil {
			return fail(h.applyFailed("writing "+f.Path, err))
		}
		undo.add(func(context.Context) error { return change.Restore() })
	}

	userUnit := "user@" + id + ".service"
	if err := step("masking "+userUnit, systemctl, "mask", userUnit); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error { return h.run(ctx, systemctl, "unmask", userUnit) })
	if err := step("reloading systemd", systemctl, "daemon-reload"); err != nil {
		return fail(err)
	}
	undo.add(func(context.Context) error { return unmountOwnerJail(h, name) })
	if err := syncOwnerJail(ctx, store, h, o.ID); err != nil {
		return fail(err)
	}
	for _, k := range keys {
		ownerKeyAddedEvent(ctx, store, h, o.ID, name, k.fp)
	}
	return OwnerAccountView{Owner: o.Name, OwnerID: o.ID, Account: name, UID: uid, Keys: len(lines)}, nil
}

// deleteOwnerAccount ends the account's sessions and removes its jail, user, keys, mail spool
// and login slice. Each step accepts work already done, so a rerun finishes an interrupted
// delete.
func deleteOwnerAccount(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args OwnerAccountArgs) error {
	o, name, uid, err := accountOwner(ctx, store, actor, args.Owner, args.OwnerID)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := store.GetOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "owner %q has no SFTP account", o.Name)
	} else if err != nil {
		return err
	}
	if err := h.run(ctx, usermod, "-s", "/sbin/nologin", "-G", "", "-L", name); err != nil && exitCode(err) != usermodNoSuchUser {
		return h.applyFailed("locking "+name, err)
	}
	if err := endSessionsOf(ctx, h, uid, name); err != nil {
		return err
	}
	if err := unmountOwnerJail(h, name); err != nil {
		return err
	}
	if err := h.FS.RemoveTree(BaseJail, name); err != nil {
		return h.applyFailed("removing the jail of "+name, err)
	}
	if err := h.run(ctx, userdel, name); err != nil && exitCode(err) != userdelNoSuchUser {
		return h.applyFailed("removing user "+name, err)
	}
	if err := h.run(ctx, groupdel, name); err != nil && exitCode(err) != groupdelNoSuchGrp {
		return h.applyFailed("removing group "+name, err)
	}
	if err := h.FS.RemoveTree(BaseMailSpool, name); err != nil {
		return h.applyFailed("removing the mail spool of "+name, err)
	}
	for _, f := range []string{"/etc/ssh/authorized_keys/" + name, "/etc/systemd/system/user-" + strconv.Itoa(uid) + ".slice.d/limits.conf"} {
		if _, err := h.Files.Remove(f); err != nil {
			return h.applyFailed("removing "+f, err)
		}
	}
	if err := h.run(ctx, systemctl, "unmask", "user@"+strconv.Itoa(uid)+".service"); err != nil {
		return h.applyFailed("unmasking user@"+strconv.Itoa(uid)+".service", err)
	}
	if err := h.run(ctx, systemctl, "daemon-reload"); err != nil {
		return h.applyFailed("reloading systemd", err)
	}
	return store.DeleteOwnerAccount(ctx, o.ID)
}

// setPassword sets an SFTP account's password through chpasswd's stdin, which also enables
// password logins for an account that had only keys.
func setPassword(ctx context.Context, h *Host, account, password string) error {
	if _, err := h.Run.Run(ctx, []string{chpasswd}, system.Opts{Stdin: strings.NewReader(account + ":" + password + "\n")}); err != nil {
		return h.applyFailed("setting the password of "+account, err)
	}
	return nil
}

func setOwnerAccountPassword(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args OwnerAccountArgs) error {
	if err := validate.AccessPassword(args.Password); err != nil {
		return invalidArg(err)
	}
	o, name, _, err := accountOwner(ctx, store, actor, "", args.OwnerID)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ownerAccountExists(ctx, store, o); err != nil {
		return err
	}
	return setPassword(ctx, h, name, args.Password)
}

func ownerAccountExists(ctx context.Context, store *state.Store, o state.Owner) error {
	if _, err := store.GetOwnerAccount(ctx, o.ID); errors.Is(err, state.ErrNotFound) {
		return api.Errorf(api.CodeNotFound, "owner %q has no SFTP account", o.Name)
	} else if err != nil {
		return err
	}
	return nil
}

// changeOwnerAccountKeys adds or removes a key and rewrites the account's authorized_keys file,
// restoring the key list if the file cannot be written.
func changeOwnerAccountKeys(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args OwnerAccountKeyArgs, add bool) (AccessKeyResult, error) {
	line, fp, err := canonicalKey(args.PublicKey)
	if err != nil {
		return AccessKeyResult{}, err
	}
	o, name, _, err := accountOwner(ctx, store, actor, "", args.OwnerID)
	if err != nil {
		return AccessKeyResult{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ownerAccountExists(ctx, store, o); err != nil {
		return AccessKeyResult{}, err
	}
	undo := func() error { return store.AddOwnerAccountKey(ctx, o.ID, line, fp) }
	if add {
		err = store.AddOwnerAccountKey(ctx, o.ID, line, fp)
		if errors.Is(err, state.ErrConflict) {
			return AccessKeyResult{}, api.Errorf(api.CodeConflict, "key %s is already authorized", fp)
		}
		undo = func() error { return store.RemoveOwnerAccountKey(ctx, o.ID, fp) }
	} else {
		err = store.RemoveOwnerAccountKey(ctx, o.ID, fp)
		if errors.Is(err, state.ErrNotFound) {
			return AccessKeyResult{}, api.Errorf(api.CodeNotFound, "key %s is not authorized", fp)
		}
	}
	if err != nil {
		return AccessKeyResult{}, err
	}
	if err := writeOwnerAuthorizedKeys(ctx, store, h, o.ID); err != nil {
		if undoErr := undo(); undoErr != nil {
			h.logger().Error("restoring the key list failed", "err", undoErr)
		}
		return AccessKeyResult{}, err
	}
	if add {
		ownerKeyAddedEvent(ctx, store, h, o.ID, name, fp)
	}
	return AccessKeyResult{Fingerprint: fp}, nil
}

// writeOwnerAuthorizedKeys renders the owner account's authorized_keys file from state.
func writeOwnerAuthorizedKeys(ctx context.Context, store *state.Store, h *Host, ownerID int64) error {
	keys, err := store.ListOwnerAccountKeys(ctx, ownerID)
	if err != nil {
		return err
	}
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k.PublicKey
	}
	f, err := render.OwnerAuthorizedKeys(ownerID, lines)
	if err != nil {
		return err
	}
	change, err := h.Files.Write(f)
	if err != nil {
		return h.applyFailed("writing "+f.Path, err)
	}
	name, uid, err := validate.OwnerAccount(ownerID)
	if err != nil {
		return err
	}
	return endSessionsIfDropped(ctx, h, change, f.Data, uid, name)
}

// ownerKeyAddedEvent tells the owner a key can now log in to its account (§11.5).
func ownerKeyAddedEvent(ctx context.Context, store *state.Store, h *Host, ownerID int64, account, fp string) {
	if _, err := store.AppendEvent(ctx, state.Event{Kind: state.EventSSHKeyAdded, OwnerID: ownerID,
		Message: "SSH key " + fp + " added to " + account}); err != nil {
		h.logger().Error("event write failed", "err", err)
	}
}
