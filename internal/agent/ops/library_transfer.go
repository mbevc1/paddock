package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// LibraryFileArgs name an archive in the transfer folder of an owner's library.
type LibraryFileArgs struct {
	OwnerID int64  `json:"owner_id"`
	File    string `json:"file"`
}

// LibraryExtractArgs are the arguments of owner.library.extract: an archive in the library's
// transfer folder and the library folder to extract it into, "" for the library itself.
// Replace needs a folder: the library itself is a mount point in the helper's sandbox.
type LibraryExtractArgs struct {
	OwnerID int64  `json:"owner_id"`
	File    string `json:"file"`
	Target  string `json:"target"`
	Replace bool   `json:"replace"`
	Unwrap  bool   `json:"unwrap"`
}

// registerLibraryTransfer adds the owner.library operations on archives. Extracting and
// exporting run the paddock transfer helper as the owner account in a sandbox that sees the
// library and its transfer folder alone, in the owner's slice.
func registerLibraryTransfer(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "owner.library.archives.list", Class: agent.ClassOwner, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		lib, err := libraryFor(ctx, store, c.Actor, args.OwnerID)
		if err != nil {
			return nil, err
		}
		return h.FS.listFolder(lib.transfer, validate.TransferFile, BaseWWW, libraryBase, lib.uid)
	}})
	r.Register(agent.Op{Name: "owner.library.archives.open", Class: agent.ClassOwner, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LibraryFileArgs](c)
		if err != nil {
			return nil, err
		}
		return openLibraryArchive(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.library.archives.delete", Class: agent.ClassOwner, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LibraryFileArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteLibraryArchive(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.library.extract", Class: agent.ClassOwner, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[LibraryExtractArgs](c)
		if err != nil {
			return nil, err
		}
		return extractIntoLibrary(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "owner.library.export", Class: agent.ClassOwner, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[OwnerAccountArgs](c)
		if err != nil {
			return nil, err
		}
		return exportLibrary(ctx, store, h, c.Actor, args.OwnerID)
	}})
}

// library is an owner's library as its transfer operations see it: the account that owns it,
// and its folder and transfer folder below BaseWWW/lib.
type library struct {
	ownerID          int64
	account          string
	uid              int
	folder, transfer string
}

// libraryFor returns the actor's view of an owner's library, which must exist.
func libraryFor(ctx context.Context, store *state.Store, actor *api.Actor, ownerID int64) (library, error) {
	o, account, uid, err := accountOwner(ctx, store, actor, "", ownerID)
	if err != nil {
		return library{}, err
	}
	if has, err := store.HasOwnerLibrary(ctx, o.ID); err != nil {
		return library{}, err
	} else if !has {
		return library{}, api.Errorf(api.CodeNotFound, "owner %q has no library", o.Name)
	}
	return library{ownerID: o.ID, account: account, uid: uid, folder: account, transfer: account + render.LibraryTransferSuffix}, nil
}

func openLibraryArchive(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args LibraryFileArgs) (any, error) {
	if err := validate.TransferFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	lib, err := libraryFor(ctx, store, actor, args.OwnerID)
	if err != nil {
		return nil, err
	}
	f, err := h.FS.openIn(lib.transfer, validate.TransferFile, BaseWWW, libraryBase, args.File, lib.uid)
	if err != nil {
		return nil, archiveErr(h, "opening an archive", args.File, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &agent.FileResult{File: f, Meta: DumpFile{Name: args.File, Size: fi.Size(), ModTime: fi.ModTime().UTC()}}, nil
}

func deleteLibraryArchive(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args LibraryFileArgs) error {
	if err := validate.TransferFile(args.File); err != nil {
		return invalidArg(err)
	}
	lib, err := libraryFor(ctx, store, actor, args.OwnerID)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dumping[lib.busyKey()] {
		return api.Errorf(api.CodeConflict, "an extract or export of the library is running")
	}
	if err := h.FS.deleteIn(lib.transfer, validate.TransferFile, BaseWWW, libraryBase, args.File, lib.uid); err != nil {
		return archiveErr(h, "deleting an archive", args.File, err)
	}
	return nil
}

func (l library) busyKey() string { return "library " + l.account }

// beginLibraryTransfer marks the library busy and refuses while the owner is over their disk
// limit or has no account to run the helper as.
func beginLibraryTransfer(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) (library, func(), error) {
	lib, err := libraryFor(ctx, store, actor, ownerID)
	if err != nil {
		return library{}, nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := store.GetOwnerAccount(ctx, lib.ownerID); err != nil {
		return library{}, nil, api.Errorf(api.CodeConflict, "create the SFTP account first: the library's files are written as that account")
	}
	if q, err := store.GetQuotaState(ctx, lib.ownerID); err != nil {
		return library{}, nil, err
	} else if q.Enforced {
		return library{}, nil, api.Errorf(api.CodeLimitExceeded, "%s", state.ErrDiskLimit.Error())
	}
	if h.dumping[lib.busyKey()] {
		return library{}, nil, api.Errorf(api.CodeConflict, "an extract or export of the library is running")
	}
	if h.dumping == nil {
		h.dumping = map[string]bool{}
	}
	h.dumping[lib.busyKey()] = true
	return lib, func() {
		h.mu.Lock()
		delete(h.dumping, lib.busyKey())
		h.mu.Unlock()
	}, nil
}

// runLibraryHelper runs paddock transfer with args, as the owner account in the library's
// sandbox and the owner's slice at low priority, with BaseWWW/lib as its folder.
func runLibraryHelper(ctx context.Context, h *Host, lib library, what string, args ...string) (transfer.Result, error) {
	props, err := render.LibrarySandboxProperties(lib.ownerID)
	if err != nil {
		return transfer.Result{}, err
	}
	argv := []string{systemdRun, "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
		"--uid=" + lib.account, "--gid=" + lib.account, "--nice=10",
		"--property=IOSchedulingClass=idle", "--property=RuntimeMaxSec=" + strconv.Itoa(int(dumpTimeout.Seconds()))}
	for _, p := range props {
		argv = append(argv, "--property="+p)
	}
	argv = append(append(argv, "--", paddockBin, "transfer"), args...)
	argv = append(argv, "-dir", BaseWWW+"/"+libraryBase, "-roots", lib.folder)
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	res, err := h.Run.Run(ctx, argv, system.Opts{})
	if err != nil {
		return transfer.Result{}, dumpFailed(h, what, err)
	}
	var out transfer.Result
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return transfer.Result{}, h.applyFailed(what, fmt.Errorf("reading the helper's result: %w", err))
	}
	return out, nil
}

func extractIntoLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args LibraryExtractArgs) (any, error) {
	if err := validate.TransferFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	target := strings.Trim(args.Target, "/")
	if target != "" {
		if err := transfer.CheckTargetIn([]string{"lib"}, "lib/"+target); err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "folder %q: %v", args.Target, err)
		}
	} else if args.Replace {
		return nil, api.Errorf(api.CodeInvalidArgument, "replace needs a folder inside the library")
	}
	lib, release, err := beginLibraryTransfer(ctx, store, h, actor, args.OwnerID)
	if err != nil {
		return nil, err
	}
	defer release()
	f, err := h.FS.openIn(lib.transfer, validate.TransferFile, BaseWWW, libraryBase, args.File, lib.uid)
	if err != nil {
		return nil, archiveErr(h, "opening an archive", args.File, err)
	}
	_ = f.Close()
	limits, err := store.GetLimits(ctx, lib.ownerID)
	if err != nil {
		return nil, err
	}
	dest := lib.folder
	if target != "" {
		dest += "/" + target
	}
	helper := []string{"extract", "-archive", lib.transfer + "/" + args.File, "-target", dest,
		"-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10)}
	if args.Replace {
		helper = append(helper, "-replace")
	}
	if args.Unwrap {
		helper = append(helper, "-unwrap")
	}
	res, err := runLibraryHelper(ctx, h, lib, "extracting "+args.File, helper...)
	if err != nil {
		return nil, err
	}
	if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+libraryBase+"/"+dest); err != nil {
		return nil, h.applyFailed("labeling the library", err)
	}
	return TransferResult{File: args.File, Target: target, Result: res}, nil
}

func exportLibrary(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, ownerID int64) (any, error) {
	lib, release, err := beginLibraryTransfer(ctx, store, h, actor, ownerID)
	if err != nil {
		return nil, err
	}
	defer release()
	file := "library-" + h.now().UTC().Format("20060102-150405") + ".tar.gz"
	res, err := runLibraryHelper(ctx, h, lib, "exporting the library", "export",
		"-out", lib.transfer+"/"+file, "-include", lib.folder)
	if err != nil {
		return nil, err
	}
	return TransferResult{File: file, Result: res}, nil
}
