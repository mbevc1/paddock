package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// helpArgs are the arguments that ask a command for its help.
var helpArgs = []string{"help", "-h", "-help", "--help"}

// newFlags returns the FlagSet of "paddock name". -h prints synopsis, about and each flag
// with its default to stderr, and the command then exits 0.
func newFlags(name, synopsis, about string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		w := fs.Output()
		fmt.Fprintf(w, "Usage: %s\n\n%s\n", synopsis, about)
		hasFlags := false
		fs.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprintln(w, "\nFlags:")
			fs.PrintDefaults()
		}
	}
	return fs
}

// parseArgs parses args with fs, taking flags after positional arguments as well as before,
// so "paddock backup location /mnt -floor 10" works. "--" ends the flags; an unknown flag is
// left for fs to report.
func parseArgs(fs *flag.FlagSet, args []string) error {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			rest = append(rest, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if f := fs.Lookup(name); f != nil && !isBoolFlag(f) && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return fs.Parse(append(append(flags, "--"), rest...))
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// wantsHelp reports whether a command group's arguments ask for its help.
func wantsHelp(args []string) bool {
	return len(args) > 0 && slices.Contains(helpArgs, args[0])
}

// groupHelp prints the help of a command with subcommands: its usage lines and what it does.
func groupHelp(w io.Writer, usage error, about string) error {
	text := strings.TrimPrefix(usage.Error(), "usage: ")
	_, err := fmt.Fprintf(w, "Usage: %s\n\n%s\nRun a subcommand with -h for its flags.\n", text, about)
	return err
}
