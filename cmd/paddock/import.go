package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

var errImportUsage = errors.New("usage: paddock import FILE --owner NAME [--renumber]")

// runImport creates a vhost from an export (§17.7), as root.
func runImport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set := newFlags("import", "paddock import FILE --owner NAME [--renumber]",
		"Create a vhost, or an owner's library, from an export made with paddock export on another server,\n"+
			"under an existing owner.\n"+
			"The vhost keeps its number, domains, PHP version and settings, files, databases with their DB users\n"+
			"and passwords, SFTP account, cron jobs and an uploaded certificate. It refuses an export whose\n"+
			"domains this server uses, or whose number it uses unless --renumber gives the vhost the next free\n"+
			"one, and undoes everything if a step fails.", stderr)
	owner := set.String("owner", "", "the owner the vhost joins (required)")
	renumber := set.Bool("renumber", false, "when this server uses the vhost's number, import it under the next free one and rename its databases and DB users")
	socket := set.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(set, args); err != nil {
		return err
	}
	if set.NArg() != 1 || *owner == "" {
		return errImportUsage
	}
	file, err := filepath.Abs(set.Arg(0))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	var v ops.ImportView
	if err := client.Await(ctx, "vhost.import", nil, "", ops.ImportArgs{File: file, Owner: *owner, Renumber: *renumber}, &v); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, describeImport(v))
	return err
}

func describeImport(v ops.ImportView) string {
	var b strings.Builder
	if v.Library != "" {
		fmt.Fprintf(&b, "Imported the library of %s (%s): %s.", v.Owner, v.Library, count(v.Files, "file"))
		for _, n := range v.Notes {
			fmt.Fprintf(&b, "\n- %s", n)
		}
		return b.String()
	}
	dbs := "no databases"
	if len(v.Databases) > 0 {
		dbs = "databases " + strings.Join(v.Databases, ", ")
	}
	cert := "Let's Encrypt"
	if v.Cert == "upload" {
		cert = "the uploaded certificate"
	}
	access := "no SFTP account"
	if v.Access {
		access = "its SFTP account"
	}
	from := ""
	if v.RenumberedFrom != "" {
		from = ", renumbered from " + v.RenumberedFrom
	}
	fmt.Fprintf(&b, "Imported %s%s (%s) for %s: %s, %s, %s, %s, %s, %s.",
		v.VhostID, from, v.Primary, v.Owner, count(v.Files, "file"), dbs, count(v.DBUsers, "DB user"), access, count(v.Cron, "cron job"), cert)
	for _, n := range v.Notes {
		fmt.Fprintf(&b, "\n- %s", n)
	}
	return b.String()
}

// count writes n things, adding an s when n is not 1.
func count(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}
