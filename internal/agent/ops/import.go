package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// ImportArgs name an export on this server and the owner the vhost joins. With Renumber, an
// export whose number this server uses gets the next free one instead of being refused.
type ImportArgs struct {
	File     string `json:"file"`
	Owner    string `json:"owner"`
	Renumber bool   `json:"renumber,omitempty"`
}

// ImportView is an imported vhost and what it brought with it. Notes are what the admin must
// still do or know, such as an account whose password could not be carried over.
type ImportView struct {
	VhostID   string           `json:"vhost_id"`
	Primary   string           `json:"primary"`
	Owner     string           `json:"owner"`
	Files     int              `json:"files"`
	Databases []string         `json:"databases"`
	DBUsers   int              `json:"db_users"`
	Cron      int              `json:"cron"`
	Access    bool             `json:"access"`
	Cert      state.CertSource `json:"cert"`
	// RenumberedFrom is the vhost's ID on its old server when it got a new number here.
	RenumberedFrom string `json:"renumbered_from,omitempty"`
	// Library is set, to the owner account whose library it now is, when the export held a
	// library rather than a vhost.
	Library string   `json:"library,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// importActor is the admin import acts as: the operation is root's alone, and each step it
// reuses checks rights the way an admin's call would.
var importActor = &api.Actor{Role: api.RoleAdmin}

// registerImport adds vhost.import, which only root calls (§17.7).
func registerImport(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.import", Class: agent.ClassRoot, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[ImportArgs](c)
		if err != nil {
			return nil, err
		}
		return importVhost(ctx, store, h, args)
	}})
}

func importVhost(ctx context.Context, store *state.Store, h *Host, args ImportArgs) (ImportView, error) {
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return ImportView{}, err
	}
	i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.Name == args.Owner })
	if i < 0 {
		return ImportView{}, api.Errorf(api.CodeNotFound, "owner %q not found", args.Owner)
	}
	owner := owners[i]

	settings, err := store.GetBackupSettings(ctx)
	if err != nil {
		return ImportView{}, err
	}
	root, err := h.FS.PrepareBackupLocation(settings.Location)
	if err != nil {
		return ImportView{}, locationErr(h, settings.Location, err)
	}
	defer root.Close()
	if err := root.MkdirAll(ExportDir, 0o700); err != nil {
		return ImportView{}, h.applyFailed("creating "+path.Join(settings.Location, ExportDir), err)
	}
	var token [6]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ImportView{}, err
	}
	// A random part keeps two imports started in the same second apart.
	stage := path.Join(ExportDir, ".import-"+h.now().UTC().Format("20060102-150405")+"-"+hex.EncodeToString(token[:]))
	defer func() {
		if err := root.RemoveAll(stage); err != nil {
			h.logger().Error("removing the import's unpacked copy failed", "dir", stage, "err", err)
		}
	}()
	m, raw, err := unpackImport(h, root, settings, stage, args.File)
	if err != nil {
		return ImportView{}, err
	}
	sroot, err := root.OpenRoot(stage)
	if err != nil {
		return ImportView{}, err
	}
	defer sroot.Close()
	if m.Library != "" {
		return importLibrary(ctx, store, h, owner, sroot, m, raw, args.File)
	}
	vs, err := decodeSettings[state.VhostSettings](raw, args.File)
	if err != nil {
		return ImportView{}, err
	}
	limits, err := store.GetLimits(ctx, owner.ID)
	if err != nil {
		return ImportView{}, err
	}
	if err := checkImport(ctx, store, h, limits, m, vs); err != nil {
		return ImportView{}, err
	}

	n := m.VhostN
	switch _, err := store.GetVhost(ctx, n); {
	case err == nil && !args.Renumber:
		return ImportView{}, api.Errorf(api.CodeConflict, "this server already has a vhost %s; import it under a new number with --renumber", vs.ID)
	case err == nil:
		n = 0
	case !errors.Is(err, state.ErrNotFound):
		return ImportView{}, err
	}
	id, err := createVhostAs(ctx, store, h, importActor, VhostCreateArgs{OwnerID: owner.ID, PrimaryDomain: vs.Primary,
		Aliases: vs.Aliases, PHPVersion: vs.PHPVersion, AllowHTTP: vs.AllowHTTP}, n)
	if err != nil {
		return ImportView{}, err
	}
	out := ImportView{VhostID: id, Primary: vs.Primary, Owner: owner.Name, Databases: []string{}, Cert: vs.Cert.Source}
	if id != vs.ID {
		out.RenumberedFrom = vs.ID
	}
	if err := fillImported(ctx, store, h, sroot, m, vs, &out); err != nil {
		if rerr := removeImported(ctx, store, h, id); rerr != nil {
			h.logger().Error("removing a failed import failed", "vhost", id, "err", rerr)
			return ImportView{}, fmt.Errorf("%w; removing the half-imported %s failed too: %w", err, id, rerr)
		}
		return ImportView{}, err
	}
	return out, nil
}

// unpackImport unpacks the export at file into stage below root, within the space the location's
// floor leaves, and returns its manifest and settings.json.
func unpackImport(h *Host, root *os.Root, settings state.BackupSettings, stage, file string) (transfer.Manifest, []byte, error) {
	if !path.IsAbs(file) || path.Clean(file) != file {
		return transfer.Manifest{}, nil, api.Errorf(api.CodeInvalidArgument, "give the export as a clean absolute path")
	}
	f, err := os.OpenFile(h.FS.hostPath(file), os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- root names the export; no link is followed.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return transfer.Manifest{}, nil, api.Errorf(api.CodeNotFound, "%s not found", file)
		}
		return transfer.Manifest{}, nil, h.applyFailed("opening "+file, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return transfer.Manifest{}, nil, api.Errorf(api.CodeInvalidArgument, "%s is not a regular file", file)
	}
	avail, size, err := h.diskSpace(h.FS.hostPath(settings.Location))
	if err != nil {
		return transfer.Manifest{}, nil, h.applyFailed("reading the free space of "+settings.Location, err)
	}
	floor := size / 100 * uint64(max(settings.FloorPct, 0))
	if avail <= floor {
		return transfer.Manifest{}, nil, api.Errorf(api.CodeLimitExceeded, "%s has less than %d %% free", settings.Location, settings.FloorPct)
	}
	lim := transfer.DefaultLimits
	lim.MaxWrite = int64(min(avail-floor, math.MaxInt64))
	m, raw, err := transfer.UnpackExport(f, root, stage, lim)
	switch {
	case errors.Is(err, transfer.ErrSpace):
		return transfer.Manifest{}, nil, api.Errorf(api.CodeLimitExceeded, "%v", err)
	case errors.Is(err, transfer.ErrUnsafe):
		return transfer.Manifest{}, nil, api.Errorf(api.CodeInvalidArgument, "%s cannot be imported: %v", file, err)
	case err != nil:
		return transfer.Manifest{}, nil, h.applyFailed("unpacking "+file, err)
	}
	return m, raw, nil
}

// decodeSettings reads an export's settings.json, refusing fields this release does not know.
func decodeSettings[T any](raw []byte, file string) (T, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var v T
	if err := dec.Decode(&v); err != nil {
		return v, api.Errorf(api.CodeInvalidArgument, "%s: reading %s: %v", file, transfer.SettingsName, err)
	}
	return v, nil
}

// checkImport refuses an export whose settings this server cannot take, before anything is
// created. Each step of the import checks its part again.
func checkImport(ctx context.Context, store *state.Store, h *Host, limits state.Limits, m transfer.Manifest, vs state.VhostSettings) error {
	bad := func(format string, a ...any) error {
		return api.Errorf(api.CodeInvalidArgument, "the export's settings: "+format, a...)
	}
	if vs.ID != m.VhostID || vs.N != m.VhostN {
		return bad("they are for %s, the manifest for %s", vs.ID, m.VhostID)
	}
	primary, aliases, err := canonicalDomains(vs.Primary, vs.Aliases)
	if err != nil {
		return err
	}
	if err := h.notReserved(ctx, store, primary, aliases); err != nil {
		return err
	}
	for _, d := range append([]string{primary}, aliases...) {
		if _, err := store.VhostByDomain(ctx, d); err == nil {
			return api.Errorf(api.CodeConflict, "domain %s is already in use on this server", d)
		} else if !errors.Is(err, state.ErrNotFound) {
			return err
		}
	}
	if err := checkPHPAllowed(ctx, store, limits, vs.PHPVersion); err != nil {
		return err
	}
	if err := validate.PHPLimits(vs.PHP.MemoryLimitMB, vs.PHP.UploadMaxMB, vs.PHP.MaxExecutionS, phpMemoryCap(limits)); err != nil {
		return bad("%v", err)
	}
	want, got := slices.Clone(m.Databases), slices.Clone(vs.Databases)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return bad("they list the databases %q, the manifest %q", vs.Databases, m.Databases)
	}
	for _, u := range vs.DBUsers {
		suffix, ok := strings.CutPrefix(u.Name, vs.ID+"_")
		if _, err := validate.DBUserName(vs.ID, suffix); err != nil || !ok {
			return bad("DB user %q is not one of %s's", u.Name, vs.ID)
		}
		if g := mariadb.Privileges(u.Grants); g != mariadb.PrivilegesAll && g != mariadb.PrivilegesRead {
			return bad("DB user %s has grants %q", u.Name, u.Grants)
		}
	}
	if vs.ReadsLibrary != "" && !isLibraryFolder(vs.ReadsLibrary) {
		return bad("the vhost reads library %q", vs.ReadsLibrary)
	}
	if a := vs.Access; a != nil {
		if a.Name != vs.ID {
			return bad("the SFTP account is %q, not %s", a.Name, vs.ID)
		}
		for _, k := range a.Keys {
			if _, _, err := canonicalKey(k); err != nil {
				return err
			}
		}
	}
	for _, j := range vs.Cron {
		if _, err := cronJob(vs.N, CronJobArgs{Schedule: j.Schedule, Script: j.Script, Args: j.Args, Enabled: j.Enabled}); err != nil {
			return err
		}
	}
	switch vs.Cert.Source {
	case state.CertACME:
	case state.CertUpload:
		if _, err := validate.CertificateBundle(vs.Cert.Chain, vs.Cert.Key, append([]string{primary}, aliases...), h.now()); err != nil {
			return bad("the uploaded certificate: %v", err)
		}
	default:
		return bad("certificate source %q", vs.Cert.Source)
	}
	return nil
}

// fillImported gives the new vhost what the export holds: PHP settings, databases and their
// dumps, DB users, the SFTP account, the files, the password hashes, an uploaded certificate
// and, last, the cron jobs, which may run at once.
func fillImported(ctx context.Context, store *state.Store, h *Host, sroot *os.Root, m transfer.Manifest, vs state.VhostSettings, out *ImportView) error {
	id := out.VhostID
	// rename gives a database or DB user named after the old vhost its name here.
	rename := func(name string) string { return id + strings.TrimPrefix(name, vs.ID) }
	if vs.PHP != (state.SettingsPHP{MemoryLimitMB: state.DefaultPHPSettings().MemoryLimitMB, UploadMaxMB: state.DefaultPHPSettings().UploadMaxMB,
		MaxExecutionS: state.DefaultPHPSettings().MaxExecutionS}) {
		if err := setPHPSettings(ctx, store, h, importActor, VhostPHPSettingsArgs{VhostID: id, MemoryLimitMB: vs.PHP.MemoryLimitMB,
			UploadMaxMB: vs.PHP.UploadMaxMB, MaxExecutionS: vs.PHP.MaxExecutionS}); err != nil {
			return err
		}
	}
	for _, d := range vs.Databases {
		if _, err := createDatabase(ctx, store, h, importActor, DBArgs{VhostID: id, Suffix: strings.TrimPrefix(d, vs.ID+"_")}); err != nil {
			return err
		}
	}
	for _, u := range vs.DBUsers {
		if _, err := createDBUser(ctx, store, h, importActor, DBUserCreateArgs{VhostID: id, Suffix: strings.TrimPrefix(u.Name, vs.ID+"_"),
			Grants: mariadb.Privileges(u.Grants)}); err != nil {
			return err
		}
	}
	out.DBUsers = len(vs.DBUsers)
	if a := vs.Access; a != nil {
		args := AccessCreateArgs{VhostID: id, Keys: a.Keys}
		if len(a.Keys) == 0 {
			// createAccess wants a password or a key; the export's hash replaces this one below.
			p, err := mariadb.NewPassword()
			if err != nil {
				return err
			}
			args.Password = p
		}
		if err := createAccess(ctx, store, h, importActor, args); err != nil {
			return err
		}
		out.Access = true
	}

	files, err := sroot.OpenRoot(transfer.FilesDir)
	if err != nil {
		return err
	}
	defer files.Close()
	var folders []string
	for _, f := range transfer.Roots {
		if fi, err := files.Lstat(f); err == nil && fi.IsDir() {
			folders = append(folders, f)
		}
	}
	if len(folders) > 0 {
		sv, release, err := beginTransfer(ctx, store, h, importActor, id)
		if err != nil {
			return err
		}
		res, err := restoreTree(ctx, store, h, sv, files, folders, "the export")
		release()
		if err != nil {
			return err
		}
		out.Files = res.Files
	}
	from := ""
	if out.RenumberedFrom != "" {
		from = vs.ID
	}
	for _, d := range vs.Databases {
		sv, done, err := beginDump(ctx, store, h, importActor, id, rename(d))
		if err != nil {
			return err
		}
		err = loadDumpFrom(ctx, h, sv, sroot, m, d, rename(d), from, "the export")
		done()
		if err != nil {
			return err
		}
		out.Databases = append(out.Databases, rename(d))
	}

	hashes := Accounts{SFTP: map[string]string{}, MariaDB: map[string]string{}}
	if a := vs.Access; a != nil {
		if a.PasswordHash != "" {
			hashes.SFTP[id] = a.PasswordHash
		} else if len(a.Keys) == 0 {
			out.Notes = append(out.Notes, "the export holds no SFTP password: set one with Change password in the vhost's SFTP access section")
		}
	}
	if vs.PrimaryDB != nil && vs.PrimaryDB.PasswordHash != "" {
		hashes.MariaDB[id] = vs.PrimaryDB.PasswordHash
	} else {
		out.Notes = append(out.Notes, "the export holds no password for DB user "+id+": reset it and update the site's configuration")
	}
	for _, u := range vs.DBUsers {
		if u.PasswordHash != "" {
			hashes.MariaDB[rename(u.Name)] = u.PasswordHash
		} else {
			out.Notes = append(out.Notes, "the export holds no password for DB user "+rename(u.Name)+": reset it")
		}
	}
	restored, err := restoreAccounts(ctx, store, h, hashes)
	if err != nil {
		return err
	}
	for _, s := range restored.Skipped {
		out.Notes = append(out.Notes, "the password hash of "+s+" was malformed and not set: reset it")
	}

	if vs.Cert.Source == state.CertUpload {
		if _, err := uploadCert(ctx, store, h, importActor, CertUploadArgs{VhostID: id, ChainPEM: vs.Cert.Chain, KeyPEM: vs.Cert.Key}); err != nil {
			return err
		}
	} else {
		out.Notes = append(out.Notes, "Let's Encrypt issues a certificate once the domains point at this server; until then certificate errors are expected")
	}
	if vs.ReadsLibrary != "" {
		notes, err := importLibrarySetting(ctx, store, h, id, vs.ReadsLibrary)
		if err != nil {
			return err
		}
		out.Notes = append(out.Notes, notes...)
	}
	for _, j := range vs.Cron {
		if err := createCron(ctx, store, h, importActor, CronJobArgs{VhostID: id, Schedule: j.Schedule, Script: j.Script,
			Args: j.Args, Enabled: j.Enabled}); err != nil {
			return err
		}
	}
	out.Cron = len(vs.Cron)
	if out.RenumberedFrom != "" {
		out.Notes = append(out.Notes, renumberNotes(vs, id, files)...)
	}
	return nil
}

// renumberNotes tells the admin what the site's configuration must change now that its vhost
// has another number, and which of its files name the old one.
func renumberNotes(vs state.VhostSettings, id string, files *os.Root) []string {
	var renamed []string
	for _, d := range vs.Databases {
		renamed = append(renamed, "database "+d+" is now "+id+strings.TrimPrefix(d, vs.ID))
	}
	renamed = append(renamed, "DB user "+vs.ID+" is now "+id)
	for _, u := range vs.DBUsers {
		renamed = append(renamed, "DB user "+u.Name+" is now "+id+strings.TrimPrefix(u.Name, vs.ID))
	}
	if vs.Access != nil {
		renamed = append(renamed, "SFTP account "+vs.Access.Name+" is now "+id)
	}
	renamed = append(renamed, "paths below "+BaseWWW+"/"+vs.ID+" are now below "+BaseWWW+"/"+id)
	notes := []string{"the vhost was " + vs.ID + " on its old server and is " + id + " here, and the database dumps were renamed to match; " +
		"update the site's configuration: " + strings.Join(renamed, "; ")}
	if paths, more := filesNaming(files, vs.ID); len(paths) > 0 {
		list := strings.Join(paths, ", ")
		if more {
			list += " and more"
		}
		notes = append(notes, "these files name "+vs.ID+": "+list)
	}
	for _, j := range vs.Cron {
		if strings.Contains(strings.Join(j.Args, " "), vs.ID) {
			notes = append(notes, "the cron job running "+j.Script+" names "+vs.ID+" in its arguments")
		}
	}
	return notes
}

// Bounds of the scan for files that name the old vhost ID.
const (
	maxNamingFiles    = 20
	maxNamingFileSize = 1 << 20
	maxNamingScan     = 256 << 20
)

// filesNaming lists the small files below files that hold id, at most maxNamingFiles of them,
// and reports whether it stopped early. It reads the export's unpacked copy, not the vhost.
func filesNaming(files *os.Root, id string) ([]string, bool) {
	var out []string
	more := false
	var scanned int64
	_ = fs.WalkDir(files.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		info, ok := smallFile(d, walkErr)
		if !ok {
			return nil
		}
		if len(out) == maxNamingFiles || scanned+info.Size() > maxNamingScan {
			more = true
			return fs.SkipAll
		}
		scanned += info.Size()
		b, err := fs.ReadFile(files.FS(), p)
		if err == nil && bytes.Contains(b, []byte(id)) {
			out = append(out, p)
		}
		return nil
	})
	return out, more
}

// removeImported tears down a vhost whose import failed, as a delete does, without telling
// its owner: the vhost never was theirs to use.
func removeImported(ctx context.Context, store *state.Store, h *Host, id string) error {
	n, err := validate.VhostID(id)
	if err != nil {
		return err
	}
	sv, err := lockedVhost(ctx, store, h, n)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	v, err := renderedVhost(ctx, store, sv)
	if err != nil {
		return err
	}
	if err := teardownVhost(ctx, store, h, sv, v); err != nil {
		return err
	}
	return store.DeleteVhost(ctx, sv.N)
}

// smallFile returns a walked entry's info when it is a readable regular file of at most
// maxNamingFileSize; anything else is left out of the scan.
func smallFile(d fs.DirEntry, walkErr error) (fs.FileInfo, bool) {
	if walkErr != nil || !d.Type().IsRegular() {
		return nil, false
	}
	info, err := d.Info()
	if err != nil || info.Size() > maxNamingFileSize {
		return nil, false
	}
	return info, true
}
