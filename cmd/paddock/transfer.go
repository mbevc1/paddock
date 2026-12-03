package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/mbevc1/paddock/internal/transfer"
)

// runTransfer extracts or creates a site archive. The agent runs it as a vhost's own user in
// the vhost's sandbox; it refuses root, so it can only touch what that user can.
func runTransfer(_ context.Context, args []string, stdout, stderr io.Writer) error {
	usage := errors.New("usage: paddock transfer extract|export|tar [flags]")
	about := "Extract, pack or stream a vhost's files. The agent runs it as the vhost's user in its sandbox."
	if wantsHelp(args) {
		if err := groupHelp(stdout, usage, about); err != nil {
			return err
		}
		return flag.ErrHelp
	}
	if os.Geteuid() == 0 {
		return errors.New("refusing to run as root; the agent runs this as a vhost's user")
	}
	if len(args) == 0 {
		return usage
	}
	fs := newFlags("transfer "+args[0], "paddock transfer "+args[0]+" [flags]", about, stderr)
	dir := fs.String("dir", "", "the vhost directory")
	var res transfer.Result
	var run func(*os.Root) error
	// stream marks a run whose stdout is the archive itself, so it prints no result.
	stream := false
	switch args[0] {
	case "extract":
		archive := fs.String("archive", "", "the archive, relative to -dir")
		target := fs.String("target", "public", "the folder to extract into, relative to -dir")
		replace := fs.Bool("replace", false, "replace the target's contents instead of merging")
		unwrap := fs.Bool("unwrap", false, "unpack the contents of the one folder the archive holds")
		maxBytes := fs.Int64("max-bytes", transfer.DefaultLimits.MaxBytes, "the most the archive may unpack to")
		run = func(root *os.Root) (err error) {
			lim := transfer.DefaultLimits
			lim.MaxBytes = min(*maxBytes, lim.MaxBytes)
			res, err = transfer.Extract(root, *archive, *target, transfer.Options{Replace: *replace, Unwrap: *unwrap}, lim)
			return err
		}
	case "export":
		out := fs.String("out", "", "the new archive, relative to -dir")
		include := fs.String("include", "public", "comma-separated folders to pack")
		run = func(root *os.Root) (err error) {
			res, err = transfer.Create(root, strings.Split(*include, ","), *out)
			return err
		}
	case "tar":
		include := fs.String("include", "public,private", "comma-separated folders to stream")
		stream = true
		run = func(root *os.Root) (err error) {
			_, err = transfer.WriteTar(root, strings.Split(*include, ","), stdout)
			return err
		}
	default:
		return usage
	}
	if err := parseArgs(fs, args[1:]); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := run(root); err != nil || stream {
		return err
	}
	return json.NewEncoder(stdout).Encode(res)
}
