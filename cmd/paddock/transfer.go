package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/transfer"
)

// runTransfer extracts or creates a site archive. The agent runs it as a vhost's own user in
// the vhost's sandbox; it refuses root, so it can only touch what that user can.
func runTransfer(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return transfer.Describe(transferCommand(ctx, args, stdout, stderr))
}

func transferCommand(_ context.Context, args []string, stdout, stderr io.Writer) error {
	usage := errors.New("usage: paddock transfer extract|export|tar|save [flags]")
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
	roots := fs.String("roots", strings.Join(transfer.Roots, ","), "extract, export and tar: comma-separated folders of -dir a target may be in")
	transferDir := fs.String("transfer", ops.TransferDir, "extract and save: the folder of -dir that streams are spooled and saved into")
	var res transfer.Result
	var run func(*os.Root) error
	// stream marks a run whose stdout is the archive itself, so it prints no result.
	stream := false
	switch args[0] {
	case "extract":
		archive := fs.String("archive", "", "the archive, relative to -dir, or - to read a tar from stdin")
		target := fs.String("target", "public", "the folder to extract into, relative to -dir")
		replace := fs.Bool("replace", false, "replace the target's contents instead of merging")
		unwrap := fs.Bool("unwrap", false, "unpack the contents of the one folder the archive holds")
		inPlace := fs.Bool("in-place", false, "with -replace, keep the target folder and swap its contents")
		maxBytes := fs.Int64("max-bytes", transfer.DefaultLimits.MaxBytes, "the most the archive may unpack to")
		run = func(root *os.Root) (err error) {
			lim := transfer.DefaultLimits
			lim.MaxBytes = min(*maxBytes, lim.MaxBytes)
			name := *archive
			if name == "-" {
				if name, err = spool(root, *transferDir, os.Stdin, lim); err != nil {
					return err
				}
				defer func() { _ = root.Remove(name) }()
			}
			res, err = transfer.Extract(root, name, *target, transfer.Options{Replace: *replace, Unwrap: *unwrap, InPlace: *inPlace,
				Roots: strings.Split(*roots, ",")}, lim)
			return err
		}
	case "export":
		out := fs.String("out", "", "the new archive, relative to -dir")
		include := fs.String("include", "public", "comma-separated folders to pack")
		run = func(root *os.Root) (err error) {
			res, err = transfer.CreateIn(root, strings.Split(*roots, ","), strings.Split(*include, ","), *out)
			return err
		}
	case "tar":
		include := fs.String("include", "public,private", "comma-separated folders to stream")
		stream = true
		run = func(root *os.Root) (err error) {
			_, err = transfer.WriteTarIn(root, strings.Split(*roots, ","), strings.Split(*include, ","), stdout)
			return err
		}
	case "save":
		out := fs.String("out", "", "the new .tar.gz archive, relative to -dir")
		maxBytes := fs.Int64("max-bytes", transfer.DefaultLimits.MaxBytes, "the most the archive may hold before compression")
		run = func(root *os.Root) (err error) {
			res, err = save(root, *transferDir, os.Stdin, *out, *maxBytes)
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
	if t := *transferDir; t == "" || strings.ContainsAny(t, "/\\") || strings.HasPrefix(t, ".") {
		return fmt.Errorf("-transfer %q must name one folder of -dir", t)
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

// spool copies a tar stream from r into the transfer folder dir, since Extract reads an archive
// in full before it writes anything, and returns the file's name below root. Tar adds at most a
// header block and padding to each entry, which bounds the copy.
func spool(root *os.Root, dir string, r io.Reader, lim transfer.Limits) (string, error) {
	name := fmt.Sprintf("%s/.restore-%d.tar", dir, os.Getpid())
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	limit := lim.MaxBytes + int64(lim.MaxEntries)*1024 + 1024
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("%w: the stream holds more than %d bytes", transfer.ErrUnsafe, limit)
	}
	if err != nil {
		_ = root.Remove(name)
		return "", err
	}
	return name, nil
}

// save writes a tar stream from r, gzipped, to out below root, a new file in the transfer
// directory; a stream longer than maxBytes is refused and its file removed.
func save(root *os.Root, dir string, r io.Reader, out string, maxBytes int64) (res transfer.Result, err error) {
	if path.Dir(out) != dir || !strings.HasSuffix(out, ".tar.gz") || strings.HasPrefix(path.Base(out), ".") {
		return res, fmt.Errorf("%w: %q is not a .tar.gz in %s", transfer.ErrUnsafe, out, dir)
	}
	f, err := root.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return res, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = root.Remove(out)
		}
	}()
	gz := gzip.NewWriter(f)
	n, err := io.Copy(gz, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return res, err
	}
	if n > maxBytes {
		return res, fmt.Errorf("%w: the backup holds more than %d bytes", transfer.ErrUnsafe, maxBytes)
	}
	res.Bytes = n
	return res, gz.Close()
}
