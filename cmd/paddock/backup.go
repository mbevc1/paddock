package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/validate"
)

// backupTimeout bounds one CLI backup: the helper and each dump stop after dumpTimeout.
const backupTimeout = 12 * time.Hour

var errBackupUsage = errors.New("usage: paddock backup location [PATH]\n       paddock backup run VHOST")

// runBackup runs the backup commands of §17.8 as root against the agent.
func runBackup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errBackupUsage
	}
	fs := flag.NewFlagSet("backup "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	call := func(op string, in, out any) error {
		ctx, cancel := context.WithTimeout(ctx, backupTimeout)
		defer cancel()
		client, err := agent.Dial(ctx, *socket)
		if err != nil {
			return err
		}
		defer client.Close()
		return client.Call(ctx, op, nil, "", in, out)
	}
	switch args[0] {
	case "location":
		if fs.NArg() > 1 {
			return errBackupUsage
		}
		var in ops.BackupLocationArgs
		if fs.NArg() == 1 {
			if err := validate.BackupLocation(fs.Arg(0)); err != nil {
				return err
			}
			in.Path = fs.Arg(0)
		}
		var v ops.BackupLocationView
		if err := call("backup.location", in, &v); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "Backups go to %s and leave %d %% of its filesystem free.\n", v.Location, v.FloorPct)
		return err
	case "run":
		if fs.NArg() != 1 {
			return errBackupUsage
		}
		if _, err := validate.VhostID(fs.Arg(0)); err != nil {
			return err
		}
		var v ops.BackupView
		if err := call("backup.run", ops.BackupRunArgs{VhostID: fs.Arg(0)}, &v); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "Backed up %s to %s: %d files, %d unchanged and linked, %s written.\n",
			v.VhostID, path.Join(v.Location, v.Folder), v.Files, v.Linked, mebibytes(v.Bytes))
		return err
	}
	return errBackupUsage
}

func mebibytes(n int64) string {
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}
