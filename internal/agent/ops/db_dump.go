package ops

import (
	"archive/zip"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	mariadbBin     = "/usr/bin/mariadb"
	mariadbDumpBin = "/usr/bin/mariadb-dump"
	// dumpTimeout bounds one import or export.
	dumpTimeout = 2 * time.Hour
	// maxDumpError bounds the client's error line passed back to the owner.
	maxDumpError = 300
)

// DBImportArgs are the arguments of db.import: a dump in the vhost's dumps directory and the
// database, by suffix, it is loaded into. Replace empties the database first.
type DBImportArgs struct {
	VhostID string `json:"vhost_id"`
	Suffix  string `json:"suffix"`
	File    string `json:"file"`
	Replace bool   `json:"replace"`
}

// DumpArgs name a dump in a vhost's dumps directory.
type DumpArgs struct {
	VhostID string `json:"vhost_id"`
	File    string `json:"file"`
}

// DumpResult names the database and dump of a finished import or export.
type DumpResult struct {
	Database string `json:"database"`
	File     string `json:"file"`
}

// registerDumps adds db.info, db.dumps.list, db.dumps.open, db.dumps.delete, db.import, and
// db.export. Imports and exports run
// as the vhost's own Linux user, which MariaDB's unix_socket login maps to the vhost's DB user,
// so they reach only the databases granted to it.
func registerDumps(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "db.dumps.list", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		dumps, err := h.FS.ListDumps(BaseWWW, sv.ID, sv.UID)
		if err != nil {
			h.logger().Warn("listing dumps failed", "vhost", sv.ID, "err", err)
			return nil, api.Errorf(api.CodeInvalidArgument, "the %s directory cannot be read", DumpsDir)
		}
		return dumps, nil
	}})
	r.Register(agent.Op{Name: "db.info", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		return databaseInfo(ctx, store, h, sv)
	}})
	r.Register(agent.Op{Name: "db.import", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBImportArgs](c)
		if err != nil {
			return nil, err
		}
		return importDatabase(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "db.export", Class: agent.ClassOwner, Collab: agent.CollabSite, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBArgs](c)
		if err != nil {
			return nil, err
		}
		return exportDatabase(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "db.dumps.open", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DumpArgs](c)
		if err != nil {
			return nil, err
		}
		return openDump(ctx, store, h, c.Actor, args)
	}})
	r.Register(agent.Op{Name: "db.dumps.delete", Class: agent.ClassOwner, Collab: agent.CollabSite, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DumpArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, deleteDump(ctx, store, h, c.Actor, args)
	}})
}

// openDump hands the caller a dump opened read-only, so the web process can serve it as a
// download without any access of its own to the vhost's files.
func openDump(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DumpArgs) (any, error) {
	if err := validate.DumpFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	sv, err := loadSite(ctx, store, actor, args.VhostID)
	if err != nil {
		return nil, err
	}
	f, err := h.FS.OpenDump(BaseWWW, sv.ID, args.File, sv.UID)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, api.Errorf(api.CodeNotFound, "dump %s not found", args.File)
	case errors.Is(err, validate.ErrInvalid):
		return nil, api.Errorf(api.CodeInvalidArgument, "%s is not a dump this panel can read", args.File)
	case err != nil:
		return nil, h.applyFailed("opening a dump", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &agent.FileResult{File: f, Meta: DumpFile{Name: args.File, Size: fi.Size(), ModTime: fi.ModTime().UTC()}}, nil
}

// deleteDump removes a dump, unless an import or export is running: it may be reading or
// writing that file.
func deleteDump(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DumpArgs) error {
	if err := validate.DumpFile(args.File); err != nil {
		return invalidArg(err)
	}
	sv, err := usableVhost(ctx, store, h, actor, args.VhostID)
	if err != nil {
		return err
	}
	defer h.mu.Unlock()
	if h.dumping[sv.ID] {
		return api.Errorf(api.CodeConflict, "an import or export of %s is running", sv.ID)
	}
	switch err := h.FS.DeleteDump(BaseWWW, sv.ID, args.File, sv.UID); {
	case errors.Is(err, fs.ErrNotExist):
		return api.Errorf(api.CodeNotFound, "dump %s not found", args.File)
	case errors.Is(err, validate.ErrInvalid):
		return api.Errorf(api.CodeInvalidArgument, "%s is not a dump this panel can delete", args.File)
	case err != nil:
		return h.applyFailed("deleting a dump", err)
	}
	return nil
}

// DatabaseInfo describes one of a vhost's databases.
type DatabaseInfo struct {
	SizeBytes int64  `json:"size_bytes"`
	Tables    int    `json:"tables"`
	Collation string `json:"collation"`
	MyISAM    int    `json:"myisam"`
	// UTF8MB3 counts tables that cannot store four-byte characters such as emoji.
	UTF8MB3 int `json:"utf8mb3"`
}

// databaseInfo describes each of the vhost's databases; one MariaDB does not report stays zero.
func databaseInfo(ctx context.Context, store *state.Store, h *Host, sv state.Vhost) (map[string]DatabaseInfo, error) {
	names, err := store.ListDatabases(ctx, sv.N)
	if err != nil {
		return nil, err
	}
	info := make(map[string]DatabaseInfo, len(names))
	for _, n := range names {
		info[n] = DatabaseInfo{}
	}
	sql, err := mariadb.DatabaseInfo(sv.ID)
	if err != nil {
		return nil, err
	}
	rows, err := h.db().Query(ctx, sql)
	if err != nil {
		return nil, h.applyFailed("reading database details", err)
	}
	for _, row := range rows {
		if len(row) != 6 {
			return nil, fmt.Errorf("unexpected database row %q", row)
		}
		if _, ok := info[row[0]]; !ok {
			continue
		}
		tables, err := strconv.Atoi(row[2])
		if err != nil {
			return nil, fmt.Errorf("table count %q: %w", row[2], err)
		}
		size, err := strconv.ParseInt(row[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("database size %q: %w", row[3], err)
		}
		myisam, err := strconv.Atoi(row[4])
		if err != nil {
			return nil, fmt.Errorf("MyISAM table count %q: %w", row[4], err)
		}
		utf8mb3, err := strconv.Atoi(row[5])
		if err != nil {
			return nil, fmt.Errorf("utf8mb3 table count %q: %w", row[5], err)
		}
		info[row[0]] = DatabaseInfo{SizeBytes: size, Tables: tables, Collation: row[1], MyISAM: myisam, UTF8MB3: utf8mb3}
	}
	return info, nil
}

// beginDump checks that the database belongs to the vhost and marks the vhost busy, so it has
// one import or export at a time and is not deleted under one. The host lock is held only
// for the check: a dump can take long, and other vhosts must not wait for it.
func beginDump(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, vhostID, database string) (state.Vhost, func(), error) {
	sv, err := usableVhost(ctx, store, h, actor, vhostID)
	if err != nil {
		return state.Vhost{}, nil, err
	}
	defer h.mu.Unlock()
	if n, err := store.DatabaseVhost(ctx, database); err != nil || n != sv.N {
		return state.Vhost{}, nil, api.Errorf(api.CodeNotFound, "database %s not found", database)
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

// asVhost runs a MariaDB client program as the vhost's Linux user, which unix_socket maps to
// its DB user; --no-defaults keeps option files out.
func asVhost(sv state.Vhost, program string, args ...string) []string {
	uid := strconv.Itoa(sv.UID)
	argv := []string{setpriv, "--reuid=" + uid, "--regid=" + uid, "--clear-groups", "--",
		program, "--no-defaults", "--socket=" + mariadb.Socket, "--user=" + sv.ID, "--default-character-set=utf8mb4"}
	return append(argv, args...)
}

// dumpFailed reports a failed client run. The client's first error line points into the
// owner's own dump, so it goes back to them; the log keeps only the exit code.
func dumpFailed(h *Host, what string, err error) error {
	var exitErr *system.ExitError
	if !errors.As(err, &exitErr) {
		return h.applyFailed(what, err)
	}
	h.logger().Warn(what+" failed", "program", exitErr.Program, "exit_code", exitErr.ExitCode)
	line, _, _ := strings.Cut(strings.TrimSpace(exitErr.Stderr), "\n")
	line = strings.TrimPrefix(line, "paddock transfer: ")
	if len(line) > maxDumpError {
		line = strings.ToValidUTF8(line[:maxDumpError], "") + "..."
	}
	if line == "" {
		return api.Errorf(api.CodeInvalidArgument, "%s failed", what)
	}
	return api.Errorf(api.CodeInvalidArgument, "%s failed: %s", what, line)
}

func importDatabase(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBImportArgs) (any, error) {
	name, err := validate.DatabaseName(args.VhostID, args.Suffix)
	if err != nil {
		return nil, invalidArg(err)
	}
	if err := validate.DumpFile(args.File); err != nil {
		return nil, invalidArg(err)
	}
	sv, done, err := beginDump(ctx, store, h, actor, args.VhostID, name)
	if err != nil {
		return nil, err
	}
	defer done()
	// While the quota is enforced the vhost cannot write to its databases, so an import would
	// fail, and with Replace it would fail after emptying the database.
	if q, err := store.GetQuotaState(ctx, sv.OwnerID); err != nil {
		return nil, err
	} else if q.Enforced {
		return nil, api.Errorf(api.CodeLimitExceeded, "%v", state.ErrDiskLimit)
	}
	src, err := h.FS.OpenDump(BaseWWW, sv.ID, args.File, sv.UID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, api.Errorf(api.CodeNotFound, "%s/%s not found", DumpsDir, args.File)
	}
	if err != nil {
		h.logger().Warn("opening a dump failed", "vhost", sv.ID, "err", err)
		return nil, api.Errorf(api.CodeInvalidArgument, "%s/%s cannot be read", DumpsDir, args.File)
	}
	defer src.Close()
	in, closeIn, err := dumpReader(src, args.File)
	if err != nil {
		return nil, api.Errorf(api.CodeInvalidArgument, "%s: %v", args.File, err)
	}
	defer closeIn()
	if err := loadDump(ctx, h, sv, name, in, args.Replace, "importing "+args.File+" into "+name); err != nil {
		return nil, err
	}
	return DumpResult{Database: name, File: args.File}, nil
}

// loadDump runs the SQL in into database as the vhost's user, emptying the database first
// with replace. The caller has checked the database is the vhost's and marked the vhost busy.
func loadDump(ctx context.Context, h *Host, sv state.Vhost, database string, in io.Reader, replace bool, what string) error {
	if replace {
		sql, err := mariadb.RecreateDatabase(database)
		if err != nil {
			return invalidArg(err)
		}
		if _, err := h.db().Exec(ctx, sql); err != nil {
			return h.applyFailed("emptying "+database, err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	// --one-database skips statements for any other database, such as after a USE in the dump.
	argv := asVhost(sv, mariadbBin, "--one-database", database)
	if _, err := h.Run.Run(ctx, argv, system.Opts{Stdin: in}); err != nil {
		return dumpFailed(h, what, err)
	}
	return nil
}

// dumpReader returns the SQL in a dump, by its name: plain .sql, .sql.gz, .sql.bz2, or a .zip
// holding exactly one .sql file. It checks the format before anything reads further, so a
// mislabelled file is refused before an import with Replace empties the database.
func dumpReader(src *os.File, name string) (io.Reader, func(), error) {
	nothing := func() {}
	switch {
	case strings.HasSuffix(name, ".sql.gz"):
		gz, err := gzip.NewReader(src)
		if err != nil {
			return nil, nothing, errors.New("not a gzip file")
		}
		return gz, func() { _ = gz.Close() }, nil
	case strings.HasSuffix(name, ".sql.bz2"):
		br := bufio.NewReader(src)
		if magic, err := br.Peek(3); err != nil || string(magic) != "BZh" {
			return nil, nothing, errors.New("not a bzip2 file")
		}
		return bzip2.NewReader(br), nothing, nil
	case strings.HasSuffix(name, ".zip"):
		fi, err := src.Stat()
		if err != nil {
			return nil, nothing, err
		}
		zr, err := zip.NewReader(src, fi.Size())
		if err != nil {
			return nil, nothing, errors.New("not a zip file")
		}
		var sqlFiles []*zip.File
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() && strings.HasSuffix(strings.ToLower(f.Name), ".sql") {
				sqlFiles = append(sqlFiles, f)
			}
		}
		if len(sqlFiles) != 1 {
			return nil, nothing, fmt.Errorf("a zip must hold exactly one .sql file, this one holds %d", len(sqlFiles))
		}
		rc, err := sqlFiles[0].Open()
		if err != nil {
			return nil, nothing, fmt.Errorf("%s in the zip cannot be read", sqlFiles[0].Name)
		}
		return rc, func() { _ = rc.Close() }, nil
	default:
		return src, nothing, nil
	}
}

func exportDatabase(ctx context.Context, store *state.Store, h *Host, actor *api.Actor, args DBArgs) (any, error) {
	name, err := validate.DatabaseName(args.VhostID, args.Suffix)
	if err != nil {
		return nil, invalidArg(err)
	}
	sv, done, err := beginDump(ctx, store, h, actor, args.VhostID, name)
	if err != nil {
		return nil, err
	}
	defer done()
	file := name + "-" + h.now().UTC().Format("20060102-150405") + ".sql.gz"
	out, err := h.FS.CreateDump(BaseWWW, sv.ID, file, sv.UID)
	if errors.Is(err, fs.ErrExist) {
		return nil, api.Errorf(api.CodeConflict, "%s/%s exists", DumpsDir, file)
	}
	if err != nil {
		return nil, h.applyFailed("creating "+DumpsDir+"/"+file, err)
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		_ = out.Close()
		if err := h.FS.RemoveDump(BaseWWW, sv.ID, file, sv.UID); err != nil {
			h.logger().Error("removing an unfinished export failed", "vhost", sv.ID, "err", err)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	gz := gzip.NewWriter(out)
	// No --events: Paddock's MariaDB disables the event scheduler, and SHOW EVENTS then fails.
	argv := asVhost(sv, mariadbDumpBin, "--single-transaction", "--quick", "--routines", "--triggers", name)
	if _, err := h.Run.Run(ctx, argv, system.Opts{Stdout: gz}); err != nil {
		return nil, dumpFailed(h, "exporting "+name, err)
	}
	if err := gz.Close(); err != nil {
		return nil, h.applyFailed("writing "+DumpsDir+"/"+file, err)
	}
	if err := out.Close(); err != nil {
		return nil, h.applyFailed("writing "+DumpsDir+"/"+file, err)
	}
	finished = true
	return DumpResult{Database: name, File: file}, nil
}
