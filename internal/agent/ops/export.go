package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// ExportDir holds exports below the backup location.
const ExportDir = "exports"

// maxSettingsBytes bounds a backup's settings.json read for an export.
const maxSettingsBytes = 16 << 20

// ExportArgs name a vhost and, with Backup, one of its full backups to pack instead of a new
// backup made by hand.
type ExportArgs struct {
	VhostID string `json:"vhost_id"`
	Backup  string `json:"backup,omitempty"`
}

// ExportView is a written export: its file, the backup it packs and what it holds.
type ExportView struct {
	VhostID   string   `json:"vhost_id"`
	File      string   `json:"file"`
	Backup    string   `json:"backup"`
	Files     int      `json:"files"`
	Databases []string `json:"databases"`
	Bytes     int64    `json:"bytes"`
}

// registerExport adds vhost.export, which only root calls: an export holds password hashes and
// any uploaded key, so the panel never offers it (§17.7).
func registerExport(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.export", Class: agent.ClassRoot, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[ExportArgs](c)
		if err != nil {
			return nil, err
		}
		return exportVhost(ctx, store, h, args)
	}})
}

func exportVhost(ctx context.Context, store *state.Store, h *Host, args ExportArgs) (ExportView, error) {
	n, err := validate.VhostID(args.VhostID)
	if err != nil {
		return ExportView{}, invalidArg(err)
	}
	sv, err := store.GetVhost(ctx, n)
	if errors.Is(err, state.ErrNotFound) {
		return ExportView{}, api.Errorf(api.CodeNotFound, "vhost %s not found", args.VhostID)
	}
	if err != nil {
		return ExportView{}, err
	}
	name := args.Backup
	if name == "" {
		b, err := BackupVhost(ctx, store, h, sv.ID, 0, manualKeep, BackupContents{Files: true, Databases: true})
		if err != nil {
			return ExportView{}, err
		}
		name = path.Base(b.Folder)
	}
	broot, m, err := openBackup(ctx, store, h, sv, name)
	if err != nil {
		return ExportView{}, err
	}
	defer broot.Close()
	vs, err := readBackupSettings(broot)
	if err != nil {
		return ExportView{}, backupErr(h, name, err)
	}
	// A plan may back up only files or only databases; an export needs both.
	if len(m.Files) == 0 {
		return ExportView{}, api.Errorf(api.CodeInvalidArgument, "backup %s holds no files; export a backup of files and databases", name)
	}
	if len(vs.Databases) > 0 && len(m.Databases) == 0 {
		return ExportView{}, api.Errorf(api.CodeInvalidArgument, "backup %s holds no database dumps; export a backup of files and databases", name)
	}
	if err := addSecrets(ctx, store, h, sv, &vs); err != nil {
		return ExportView{}, err
	}
	body, err := json.Marshal(vs)
	if err != nil {
		return ExportView{}, err
	}
	settings, err := store.GetBackupSettings(ctx)
	if err != nil {
		return ExportView{}, err
	}
	written, file, err := writeExport(h, settings, sv.ID+"-"+name+".tar.gz", broot, body)
	if err != nil {
		return ExportView{}, err
	}
	files := 0
	for _, f := range m.Files {
		if f.Type == transfer.EntryFile {
			files++
		}
	}
	return ExportView{VhostID: sv.ID, File: file, Backup: sv.ID + "/" + name, Files: files, Databases: m.Databases, Bytes: written}, nil
}

// readBackupSettings reads the settings.json a backup recorded.
func readBackupSettings(broot *os.Root) (state.VhostSettings, error) {
	f, err := broot.Open(transfer.SettingsName)
	if err != nil {
		return state.VhostSettings{}, err
	}
	defer f.Close()
	var vs state.VhostSettings
	if err := json.NewDecoder(io.LimitReader(f, maxSettingsBytes)).Decode(&vs); err != nil {
		return state.VhostSettings{}, fmt.Errorf("%w: reading %s: %w", transfer.ErrUnsafe, transfer.SettingsName, err)
	}
	return vs, nil
}

// addSecrets puts into vs what a backup leaves out and an import needs: the SFTP account's and
// DB users' password hashes, and an uploaded certificate with its key.
func addSecrets(ctx context.Context, store *state.Store, h *Host, sv state.Vhost, vs *state.VhostSettings) error {
	acc, err := readAccounts(ctx, store, h)
	if err != nil {
		return err
	}
	if vs.Access != nil {
		vs.Access.PasswordHash = acc.SFTP[vs.Access.Name]
	}
	if hash, ok := acc.MariaDB[sv.ID]; ok {
		vs.PrimaryDB = &state.SettingsPrimaryDB{PasswordHash: hash}
	}
	for i := range vs.DBUsers {
		vs.DBUsers[i].PasswordHash = acc.MariaDB[vs.DBUsers[i].Name]
	}
	if vs.Cert.Source != state.CertUpload {
		return nil
	}
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	chainPath, keyPath := render.CertPaths(v)
	for p, dst := range map[string]*string{chainPath: &vs.Cert.Chain, keyPath: &vs.Cert.Key} {
		b, err := os.ReadFile(h.FS.hostPath(p)) // #nosec G304 -- a fixed path below /etc/pki/paddock named by the vhost ID.
		if err != nil {
			return h.applyFailed("reading the uploaded certificate of "+sv.ID, err)
		}
		*dst = string(b)
	}
	return nil
}

// errExportBudget reports an export that would pass the space the location's floor leaves.
var errExportBudget = fmt.Errorf("%w: the export would pass the free-space floor", transfer.ErrSpace)

// writeExport packs the backup in broot into ExportDir/name below the backup location, root's
// alone, within the space the floor leaves. It returns the bytes written and the file's path.
func writeExport(h *Host, settings state.BackupSettings, name string, broot *os.Root, body []byte) (int64, string, error) {
	loc := settings.Location
	root, err := h.FS.PrepareBackupLocation(loc)
	if err != nil {
		return 0, "", locationErr(h, loc, err)
	}
	defer root.Close()
	if err := root.MkdirAll(ExportDir, 0o700); err != nil {
		return 0, "", h.applyFailed("creating "+path.Join(loc, ExportDir), err)
	}
	target := path.Join(ExportDir, name)
	file := path.Join(loc, target)
	if _, err := root.Lstat(target); err == nil {
		return 0, "", api.Errorf(api.CodeConflict, "this backup is already exported as %s", file)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, "", err
	}
	avail, size, err := h.diskSpace(h.FS.hostPath(loc))
	if err != nil {
		return 0, "", h.applyFailed("reading the free space of "+loc, err)
	}
	floor := size / 100 * uint64(max(settings.FloorPct, 0))
	if avail <= floor {
		return 0, "", api.Errorf(api.CodeLimitExceeded, "%s has less than %d %% free", loc, settings.FloorPct)
	}

	tmp := path.Join(ExportDir, "."+name+".tmp")
	out, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", h.applyFailed("creating "+file, err)
	}
	bw := &budgetWriter{w: out, left: int64(min(avail-floor, math.MaxInt64)), err: errExportBudget}
	_, err = transfer.WriteExport(broot, ".", body, bw)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, target)
	}
	if err != nil {
		_ = root.Remove(tmp)
		switch {
		case errors.Is(err, transfer.ErrSpace):
			return 0, "", api.Errorf(api.CodeLimitExceeded, "%v", err)
		case errors.Is(err, transfer.ErrUnsafe):
			return 0, "", api.Errorf(api.CodeInvalidArgument, "the backup cannot be exported: %v", err)
		}
		return 0, "", h.applyFailed("writing "+file, err)
	}
	return bw.n, file, nil
}
