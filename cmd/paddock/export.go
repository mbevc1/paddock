package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/validate"
)

var errExportUsage = errors.New("usage: paddock export VHOST | --library OWNER [--from BACKUP] [--out FILE]")

// runExport writes a vhost's export (§17.7), as root.
func runExport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set := newFlags("export", "paddock export VHOST | --library OWNER [--from BACKUP] [--out FILE]",
		"Pack a vhost into one archive to import on another server: its files, database dumps and settings,\n"+
			"with the SFTP and DB password hashes and any uploaded certificate key. With --library, pack an\n"+
			"owner's library instead, which moves on its own. Without --from it backs the vhost or library up\n"+
			"first, by hand. The archive is root's alone (0600) and goes to the backup location's exports\n"+
			"folder, or to --out.", stderr)
	library := set.String("library", "", "export this owner's library instead of a vhost")
	from := set.String("from", "", "pack this backup, such as 20261204-030000, instead of a new one")
	out := set.String("out", "", "move the archive here; the file must not exist")
	socket := set.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(set, args); err != nil {
		return err
	}
	req := ops.ExportArgs{Library: *library, Backup: *from}
	switch {
	case *library != "" && set.NArg() == 0:
	case *library == "" && set.NArg() == 1:
		if _, err := validate.VhostID(set.Arg(0)); err != nil {
			return err
		}
		req.VhostID = set.Arg(0)
	default:
		return errExportUsage
	}
	ctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	var v ops.ExportView
	if err := client.Await(ctx, "vhost.export", nil, "", req, &v); err != nil {
		return err
	}
	if *out != "" {
		if err := moveExport(v.File, *out); err != nil {
			return fmt.Errorf("the export is at %s, but moving it failed: %w", v.File, err)
		}
		v.File = *out
	}
	_, err = fmt.Fprintln(stdout, describeExport(v))
	return err
}

// moveExport moves the export at src to dst, which must not exist: by hard-linking it there, or
// where that fails, as across filesystems, by copying it root's alone; then it removes src.
func moveExport(src, dst string) error {
	dst, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s exists", dst)
	}
	err = os.Link(src, dst)
	if err == nil {
		return os.Remove(src)
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	in, err := os.Open(src) // #nosec G304 -- the agent's own export, read as root.
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- root chose the path.
	if err != nil {
		return err
	}
	_, err = io.Copy(f, in)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

func describeExport(v ops.ExportView) string {
	if _, ok := ops.LibraryItemOwner(v.VhostID); ok {
		return fmt.Sprintf("Exported %s from backup %s to %s: %d files, %s.\n"+
			"Import it with paddock import before the vhosts that read it, so they get their Library setting back.",
			v.VhostID, v.Backup, v.File, v.Files, mebibytes(uint64(max(v.Bytes, 0))))
	}
	dbs := "no databases"
	if len(v.Databases) > 0 {
		dbs = "databases " + strings.Join(v.Databases, ", ")
	}
	s := fmt.Sprintf("Exported %s from backup %s to %s: %d files, %s, %s.\n"+
		"It holds password hashes and any uploaded certificate key: keep it root's and delete it after the import.",
		v.VhostID, v.Backup, v.File, v.Files, dbs, mebibytes(uint64(max(v.Bytes, 0))))
	if v.ReadsLibrary != "" {
		s += "\nIt reads its owner's library (" + v.ReadsLibrary + "), which this archive does not hold: export it with paddock export --library OWNER."
	}
	return s
}
