// Command paddock is the Paddock hosting panel: a root agent that changes the host and a web
// panel that drives it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

var errNotImplemented = errors.New("not implemented yet")

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, args []string, stdout, stderr io.Writer) error
}

func commands() []command {
	return []command{
		{"agent", "run the root agent on /run/paddock/agent.sock", runAgent},
		{"web", "run the web panel (as user paddock)", runWeb},
		{"setup", "create the databases and the first admin (root)", runSetup},
		{"teardown", "remove all vhosts and Paddock's host configuration", notImplemented},
		{"reconcile", "re-render and re-apply everything from state.db (root)", runReconcile},
		{"backup", "manage the backup location and plans, or back up now (root)", runBackup},
		{"export", "pack a vhost into one archive to move it to another server (root)", runExport},
		{"import", "create a vhost from an export of another server (root)", runImport},
		{"db", "show, restart, upgrade or tune the database server (root)", runDB},
		{"admin", "add an admin, reset an admin's TOTP, or reset a password (root)", runAdmin},
		{"owner-account", "create or remove an owner's SFTP account (root)", runOwnerAccount},
		{"owner-defaults", "show or change the limits new owners start with (root)", runOwnerDefaults},
		{"agent-notify", "as root, ask the agent to activate certificates mod_md renewed", runAgentNotify},
		{"transfer", "extract or create a site archive (run by the agent as a vhost's user)", runTransfer},
		{"app", "start or check an app vhost's program (run as the vhost's user)", runApp},
		{"mailgw", "run the mail gateway (as user paddock-mail)", runMailgw},
		{"sendmail", "hand a message to the mail gateway, as PHP's mail() does", runSendmail},
		{"version", "print the version, commit and Go toolchain; -agent or -all for the running agent's (root)", runVersion},
	}
}

func notImplemented(context.Context, []string, io.Writer, io.Writer) error {
	return errNotImplemented
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: paddock <command> [arguments]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-13s %s\n", c.name, c.summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run paddock help <command>, or a command with -h, for its arguments and flags;")
	fmt.Fprintln(w, "paddock -v, -version or --version prints the version.")
}

// run returns the process exit code: 0 on success, 1 when a command fails, 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	name := args[0]
	if slices.Contains([]string{"-v", "-version", "--version"}, name) {
		name, args = "version", []string{"version"}
	}
	if slices.Contains(helpArgs, name) {
		if len(args) == 1 {
			usage(stdout)
			return 0
		}
		// "paddock help backup" is "paddock backup -h".
		name, args = args[1], []string{args[1], "-h"}
	}
	for _, c := range commands() {
		if c.name != name {
			continue
		}
		if err := c.run(ctx, args[1:], stdout, stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(stderr, "paddock %s: %v\n", name, err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "paddock: unknown command %q\n\n", name)
	usage(stderr)
	return 2
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, argsFor(os.Args), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
