package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	systemdRun = "/usr/bin/systemd-run"
	paddockBin = "/usr/bin/paddock"
)

// Export scopes: the public folder only, or public and private.
const (
	ScopePublic = "public"
	ScopeSite   = "site"
)

// TransferExtractArgs are the arguments of files.extract: an archive in the transfer
// directory, the folder to extract it into, whether it replaces that folder's contents, and
// whether the one folder an archive holds is left out (transfer.Options).
type TransferExtractArgs struct {
	VhostID string `json:"vhost_id"`
	File    string `json:"file"`
	Target  string `json:"target"`
	Replace bool   `json:"replace"`
	Unwrap  bool   `json:"unwrap"`
}

// TransferExportArgs are the arguments of files.export.
type TransferExportArgs struct {
	VhostID string `json:"vhost_id"`
	Scope   string `json:"scope"`
}

// TransferResult names the archive and folder of a finished extract or export.
type TransferResult struct {
	File   string `json:"file"`
	Target string `json:"target,omitempty"`
	transfer.Result
}

// registerTransfer adds files.archives.list, files.archives.open, files.archives.delete,
// files.extract, and files.export. Extracting and exporting run the paddock transfer helper
// as the vhost's own user in its sandbox and its owner's slice, so a hostile archive can only
// write what that user could upload over SFTP, and the work counts against the owner's limits.
func registerTransfer(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "files.archives.list", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadFiles(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		files, err := h.FS.ListArchives(BaseWWW, sv.ID, sv.UID)
		if err != nil {
			h.logger().Warn("listing archives failed", "vhost", sv.ID, "err", err)
			return nil, api.Errorf(api.CodeInvalidArgument, "the %s directory cannot be read", TransferDir)
		}
		return files, nil
	}})
	r.Register(agent.Op{Name: "files.archives.open", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DumpArgs](c)
		if err != nil {
			return nil, err
		}
		return openArchive(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "files.archives.delete", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DumpArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteArchive(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "files.extract", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[TransferExtractArgs](c)
		if err != nil {
			return nil, err
		}
		return extractArchive(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "files.export", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[TransferExportArgs](c)
		if err != nil {
			return nil, err
		}
		return exportSite(ctx, store, h, c.Actor, args)
	}})
}

// archiveErr maps a failure to open or delete an archive for the caller.
func archiveErr(h *Host, what, file string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return api.Errorf(api.CodeNotFound, "archive %s not found", file)
	case errors.Is(err, validate.ErrInvalid):
		return api.Errorf(api.CodeInvalidArgument, "%s is not an archive this panel can use", file)
	}
	return h.applyFailed(what, err)
}

func openArchive(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DumpArgs) (any, error) {
	if err := validate.TransferFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	sv, err := loadFiles(ctx, store, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	f, err := h.FS.OpenArchive(BaseWWW, sv.ID, args.File, sv.UID)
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

func deleteArchive(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DumpArgs) error {
	if err := validate.TransferFile(args.File); err != nil {
		return invalidArg(err)
	}
	sv, err := usableFiles(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if h.dumping[sv.ID] {
		return api.Errorf(api.CodeConflict, "an import or export of %s is running", sv.ID)
	}
	if err := h.FS.DeleteArchive(BaseWWW, sv.ID, args.File, sv.UID); err != nil {
		return archiveErr(h, "deleting an archive", args.File, err)
	}
	return nil
}

// beginTransfer marks the vhost busy, as beginDump does, and refuses while the owner is over
// their disk limit, since the work writes files.
func beginTransfer(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (state.Vhost, func(), error) {
	return beginTransferWith(ctx, store, h, actor, vhostID, usableVhost)
}

// beginFileTransfer is beginTransfer for work on a vhost's files alone, which a redirect with its
// private space on also has.
func beginFileTransfer(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string) (state.Vhost, func(), error) {
	return beginTransferWith(ctx, store, h, actor, vhostID, usableFiles)
}

func beginTransferWith(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID string,
	usable func(context.Context, *state.Store, *Host, *api.Actor, string) (state.Vhost, error)) (state.Vhost, func(), error) {
	sv, err := usable(ctx, store, h, actor, vhostID)
	if err != nil {
		return state.Vhost{}, nil, err
	}
	defer h.mu.Unlock()
	if q, err := store.GetQuotaState(ctx, sv.OwnerID); err != nil {
		return state.Vhost{}, nil, err
	} else if q.Enforced {
		return state.Vhost{}, nil, api.Errorf(api.CodeLimitExceeded, "%s", state.ErrDiskLimit.Error())
	}
	if h.dumping[sv.ID] {
		return state.Vhost{}, nil, api.Errorf(api.CodeConflict, "an import or export of %s is running", sv.ID)
	}
	if h.dumping == nil {
		h.dumping = map[string]bool{}
	}
	h.dumping[sv.ID] = true
	return sv, func() {
		h.mu.Lock()
		delete(h.dumping, sv.ID)
		h.mu.Unlock()
	}, nil
}

// helperArgv runs paddock transfer with args as sandboxedArgv does.
func helperArgv(ctx context.Context, store *state.Store, sv state.Vhost, args ...string) ([]string, error) {
	return sandboxedArgv(ctx, store, sv, append([]string{"transfer"}, args...)...)
}

// sandboxedArgv runs paddock with args as the vhost's user in its sandbox and owner slice, at low
// priority.
func sandboxedArgv(ctx context.Context, store *state.Store, sv state.Vhost, args ...string) ([]string, error) {
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return nil, err
	}
	props, err := render.SandboxProperties(v)
	if err != nil {
		return nil, err
	}
	argv := []string{systemdRun, "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
		"--uid=" + sv.ID, "--gid=" + sv.ID, "--nice=10",
		"--property=IOSchedulingClass=idle", "--property=RuntimeMaxSec=" + strconv.Itoa(int(dumpTimeout.Seconds()))}
	for _, p := range props {
		argv = append(argv, "--property="+p)
	}
	return append(append(argv, "--", paddockBin), args...), nil
}

// runHelper runs the helper and decodes the result it prints.
func runHelper(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, what string, args ...string) (transfer.Result, error) {
	return runHelperIn(ctx, store, h, sv, what, nil, args...)
}

// runHelperIn runs the helper with stdin, as runHelper does.
func runHelperIn(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, what string, stdin io.Reader, args ...string) (transfer.Result, error) {
	argv, err := helperArgv(ctx, store, sv, args...)
	if err != nil {
		return transfer.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	res, err := h.Run.Run(ctx, argv, system.Opts{Stdin: stdin})
	if err != nil {
		return transfer.Result{}, dumpFailed(h, what, err)
	}
	var out transfer.Result
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return transfer.Result{}, h.applyFailed(what, fmt.Errorf("reading the helper's result: %w", err))
	}
	return out, nil
}

func extractArchive(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args TransferExtractArgs) (any, error) {
	if err := validate.TransferFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	if err := transfer.CheckTarget(args.Target); err != nil {
		return nil, api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	sv, release, err := beginTransfer(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer release()
	f, err := h.FS.OpenArchive(BaseWWW, sv.ID, args.File, sv.UID)
	if err != nil {
		return nil, archiveErr(h, "opening an archive", args.File, err)
	}
	_ = f.Close()
	limits, err := store.GetLimits(ctx, sv.OwnerID)
	if err != nil {
		return nil, err
	}
	helper := []string{"extract", "-dir", BaseWWW + "/" + sv.ID, "-archive", TransferDir + "/" + args.File,
		"-target", args.Target, "-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10)}
	if args.Replace {
		helper = append(helper, "-replace")
		// The vhost's own folder is not its user's to write, so a whole top folder cannot be
		// staged beside itself; it keeps its place and swaps its contents instead.
		if slices.Contains(transfer.Roots, args.Target) {
			helper = append(helper, "-in-place")
		}
	}
	if args.Unwrap {
		helper = append(helper, "-unwrap")
	}
	res, err := runHelper(ctx, store, h, sv, "extracting "+args.File, helper...)
	if err != nil {
		return nil, err
	}
	// The extracted files take their folder's labels on creation; this also covers a
	// replaced folder.
	if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+sv.ID+"/"+args.Target); err != nil {
		return nil, h.applyFailed("labeling "+args.Target, err)
	}
	return TransferResult{File: args.File, Target: args.Target, Result: res}, nil
}

func exportSite(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args TransferExportArgs) (any, error) {
	include := map[string]string{ScopePublic: "public", ScopeSite: "public,private"}[args.Scope]
	if include == "" {
		return nil, api.Errorf(api.CodeInvalidArgument, "scope must be %s or %s", ScopePublic, ScopeSite)
	}
	sv, release, err := beginTransfer(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := h.FS.EnsureTransferDir(BaseWWW, sv.ID, sv.UID); err != nil {
		return nil, h.applyFailed("creating the "+TransferDir+" directory", err)
	}
	file := args.Scope + "-" + h.now().UTC().Format("20060102-150405") + ".tar.gz"
	res, err := runHelper(ctx, store, h, sv, "exporting "+args.Scope, "export", "-dir", BaseWWW+"/"+sv.ID,
		"-out", TransferDir+"/"+file, "-include", include)
	if err != nil {
		return nil, err
	}
	return TransferResult{File: file, Result: res}, nil
}
