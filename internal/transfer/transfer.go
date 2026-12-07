// Package transfer unpacks site archives into a vhost and packs a vhost's files into one. It
// runs as the vhost's own user, so it can touch only what that user could upload over SFTP;
// every path also stays inside an os.Root, and an archive is checked in full before anything
// is written.
package transfer

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// ErrUnsafe reports an archive entry that could write outside its target or is not a plain
// file, folder or contained link.
var ErrUnsafe = errors.New("unsafe archive")

// Limits bound one extraction; the vhost's disk quota bounds it again.
type Limits struct {
	MaxEntries int
	MaxBytes   int64
	// MaxWrite bounds the bytes Snapshot copies, so a backup stops before it takes the space
	// its filesystem must keep free; 0 means no bound.
	MaxWrite int64
}

// ErrSpace reports a snapshot that would copy more than Limits.MaxWrite.
var ErrSpace = errors.New("not enough free space")

// DefaultLimits allow a large site while stopping an archive that expands without end.
var DefaultLimits = Limits{MaxEntries: 200_000, MaxBytes: 20 << 30}

// Result counts what an extraction or export wrote.
type Result struct {
	Files int   `json:"files"`
	Dirs  int   `json:"dirs"`
	Links int   `json:"links"`
	Bytes int64 `json:"bytes"`
	// Unwrapped names the folder an extraction left out because the archive held nothing else.
	Unwrapped string `json:"unwrapped,omitempty"`
}

// Options choose how Extract unpacks an archive.
type Options struct {
	// Replace makes the target's contents give way to the archive's instead of merging.
	Replace bool
	// Unwrap unpacks the contents of the one folder an archive holds, such as wordpress/,
	// rather than the folder itself. An archive with anything else at its top is unpacked as is.
	Unwrap bool
	// Roots are the folders a target may be in; nil means Roots.
	Roots []string
	// InPlace makes Replace keep the target folder itself and swap its contents, for a target
	// that must not move, such as a mount point or a folder with its own disk quota project.
	InPlace bool
}

// Roots are the top-level folders of a vhost an archive may be extracted into or exported from.
var Roots = []string{"public", "private"}

// CheckTarget checks a folder relative to the vhost directory, such as "public" or
// "private/app": one of Roots, optionally with subfolders.
func CheckTarget(target string) error { return CheckTargetIn(Roots, target) }

// CheckTargetIn checks a folder as CheckTarget does, against roots.
func CheckTargetIn(roots []string, target string) error {
	segs := strings.Split(target, "/")
	if !slices.Contains(roots, segs[0]) {
		return fmt.Errorf("%w: target %q must be %s, or a folder inside them", ErrUnsafe, target, strings.Join(roots, " or "))
	}
	for _, s := range segs[1:] {
		if !safeSegment(s) {
			return fmt.Errorf("%w: target %q has an invalid folder name %q", ErrUnsafe, target, s)
		}
	}
	return nil
}

// Formats are the archive endings Extract reads.
var Formats = []string{".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2"}

func format(name string) string {
	for _, f := range Formats {
		if strings.HasSuffix(name, f) {
			return f
		}
	}
	return ""
}

func safeSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 255 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\\' {
			return false
		}
	}
	return true
}

// entryName checks an entry's path and returns it without "./" or a trailing slash; "" is
// the archive's own root, which is skipped.
func entryName(name string) (string, error) {
	n := strings.TrimSuffix(strings.TrimPrefix(name, "./"), "/")
	if n == "" || n == "." {
		return "", nil
	}
	if strings.HasPrefix(n, "/") || len(n) > 4096 {
		return "", fmt.Errorf("%w: entry %q has an absolute or overlong path", ErrUnsafe, name)
	}
	for _, s := range strings.Split(n, "/") {
		if !safeSegment(s) {
			return "", fmt.Errorf("%w: entry %q has an invalid path", ErrUnsafe, name)
		}
	}
	return n, nil
}

// checkLink refuses a link that is absolute or points above the extraction folder.
func checkLink(name, target string) error {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsRune(target, 0) {
		return fmt.Errorf("%w: link %q points to %q, outside the archive", ErrUnsafe, name, target)
	}
	resolved := path.Clean(path.Join(path.Dir(name), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("%w: link %q points to %q, outside the archive", ErrUnsafe, name, target)
	}
	return nil
}

type kind int

const (
	kindDir kind = iota
	kindFile
	kindLink
	kindSkip
)

type entry struct {
	name    string
	kind    kind
	size    int64
	exec    bool
	link    string
	modTime time.Time
	open    func() (io.ReadCloser, error)
}

// walk calls fn for each entry of the archive in order.
func walk(f *os.File, name string, fn func(entry) error) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	switch format(name) {
	case ".zip":
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(f, fi.Size())
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		for _, zf := range zr.File {
			e, err := zipEntry(zf)
			if err != nil {
				return err
			}
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	case ".tar":
		return walkTar(f, fn)
	case ".tar.gz", ".tgz":
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		defer gz.Close()
		return walkTar(gz, fn)
	case ".tar.bz2":
		return walkTar(bzip2.NewReader(f), fn)
	}
	return fmt.Errorf("%w: %s is not a %s file", ErrUnsafe, name, strings.Join(Formats, ", "))
}

func zipEntry(zf *zip.File) (entry, error) {
	e := entry{name: zf.Name, modTime: zf.Modified, open: func() (io.ReadCloser, error) { return zf.Open() }}
	mode := zf.Mode()
	switch {
	case mode.IsDir():
		e.kind = kindDir
	case mode.IsRegular():
		if zf.UncompressedSize64 > math.MaxInt64 {
			return e, fmt.Errorf("%w: entry %q is too large", ErrUnsafe, zf.Name)
		}
		e.kind, e.size, e.exec = kindFile, int64(zf.UncompressedSize64), mode&0o111 != 0
	case mode&fs.ModeSymlink != 0:
		r, err := zf.Open()
		if err != nil {
			return e, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 4097))
		_ = r.Close()
		if err != nil {
			return e, err
		}
		e.kind, e.link = kindLink, string(b)
	default:
		return e, fmt.Errorf("%w: entry %q is not a file, folder or link", ErrUnsafe, zf.Name)
	}
	return e, nil
}

func walkTar(r io.Reader, fn func(entry) error) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the archive: %w", err)
		}
		e := entry{name: h.Name, modTime: h.ModTime, open: func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }}
		switch h.Typeflag {
		case tar.TypeDir:
			e.kind = kindDir
		case tar.TypeReg:
			e.kind, e.size, e.exec = kindFile, h.Size, h.Mode&0o111 != 0
		case tar.TypeSymlink:
			e.kind, e.link = kindLink, h.Linkname
		case tar.TypeXGlobalHeader:
			e.kind = kindSkip
		default:
			return fmt.Errorf("%w: entry %q is not a file, folder or link", ErrUnsafe, h.Name)
		}
		if err := fn(e); err != nil {
			return err
		}
	}
}

// check reads the whole archive without writing, so a bad entry stops it before anything
// changes. With unwrap it returns the folder that wraps every entry, if there is one.
func check(f *os.File, name string, lim Limits, unwrap bool) (string, error) {
	entries, total := 0, int64(0)
	var links [][2]string
	top, single, nested := "", true, false
	err := walk(f, name, func(e entry) error {
		if e.kind == kindSkip {
			return nil
		}
		n, err := entryName(e.name)
		if err != nil || n == "" {
			return err
		}
		first, _, deeper := strings.Cut(n, "/")
		switch {
		case top == "":
			top = first
		case first != top:
			single = false
		}
		if deeper {
			nested = true
		} else if e.kind != kindDir {
			single = false
		}
		if e.kind == kindLink {
			links = append(links, [2]string{n, e.link})
		}
		entries++
		total += e.size
		if entries > lim.MaxEntries {
			return fmt.Errorf("%w: more than %d entries", ErrUnsafe, lim.MaxEntries)
		}
		if total > lim.MaxBytes {
			return fmt.Errorf("%w: more than %d MB once unpacked", ErrUnsafe, lim.MaxBytes>>20)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	wrapper := ""
	if unwrap && single && nested {
		wrapper = top
	}
	// A link is checked where it lands, since unwrapping takes one folder off its path.
	for _, l := range links {
		if err := checkLink(strip(l[0], wrapper), l[1]); err != nil {
			return "", err
		}
	}
	return wrapper, nil
}

// strip returns an entry's path inside wrapper, or "" for wrapper itself.
func strip(name, wrapper string) string {
	if wrapper == "" {
		return name
	}
	if name == wrapper {
		return ""
	}
	return strings.TrimPrefix(name, wrapper+"/")
}

// Extract unpacks the archive at archive, relative to the vhost directory root, into target.
// With opt.Replace the target's contents give way to the archive's: it is unpacked into a
// staging folder beside the target, which then takes the target's place. Otherwise the archive
// is merged in, overwriting files with the same path.
func Extract(root *os.Root, archive, target string, opt Options, lim Limits) (Result, error) {
	roots := opt.Roots
	if roots == nil {
		roots = Roots
	}
	if err := CheckTargetIn(roots, target); err != nil {
		return Result{}, err
	}
	f, err := root.Open(archive)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return Result{}, fmt.Errorf("%w: %s is not a regular file", ErrUnsafe, archive)
	}
	wrapper, err := check(f, archive, lim, opt.Unwrap)
	if err != nil {
		return Result{}, err
	}
	if !opt.Replace {
		if err := root.MkdirAll(target, 0o755); err != nil {
			return Result{}, err
		}
		dest, err := root.OpenRoot(target)
		if err != nil {
			return Result{}, err
		}
		defer dest.Close()
		return unpack(f, archive, dest, lim, wrapper)
	}

	if opt.InPlace {
		return replaceInPlace(root, f, archive, target, lim, wrapper)
	}
	staging, old := target+".paddock-new", target+".paddock-old"
	for _, p := range []string{staging, old} {
		if err := root.RemoveAll(p); err != nil {
			return Result{}, err
		}
	}
	if err := root.MkdirAll(staging, 0o755); err != nil {
		return Result{}, err
	}
	dest, err := root.OpenRoot(staging)
	if err != nil {
		return Result{}, err
	}
	res, err := unpack(f, archive, dest, lim, wrapper)
	_ = dest.Close()
	if err != nil {
		_ = root.RemoveAll(staging)
		return Result{}, err
	}
	if err := swap(root, target, staging, old); err != nil {
		_ = root.RemoveAll(staging)
		return Result{}, err
	}
	return res, root.RemoveAll(old)
}

// Staging folders of an in-place replace, inside its target.
const (
	inPlaceNew = ".paddock-new"
	inPlaceOld = ".paddock-old"
)

// replaceInPlace unpacks f into a staging folder inside target, moves target's other entries
// aside into a second one, and moves the unpacked entries up into target. A failed move puts
// the old entries back. Entries keep target's disk quota project, since they never leave it.
func replaceInPlace(root *os.Root, f *os.File, archive, target string, lim Limits, wrapper string) (Result, error) {
	if err := root.MkdirAll(target, 0o755); err != nil {
		return Result{}, err
	}
	dir, err := root.OpenRoot(target)
	if err != nil {
		return Result{}, err
	}
	defer dir.Close()
	for _, p := range []string{inPlaceNew, inPlaceOld} {
		if err := dir.RemoveAll(p); err != nil {
			return Result{}, err
		}
	}
	if err := dir.Mkdir(inPlaceNew, 0o700); err != nil {
		return Result{}, err
	}
	dest, err := dir.OpenRoot(inPlaceNew)
	if err != nil {
		return Result{}, err
	}
	res, err := unpack(f, archive, dest, lim, wrapper)
	_ = dest.Close()
	if err == nil {
		for _, p := range []string{inPlaceNew, inPlaceOld} {
			if _, lerr := dir.Lstat(path.Join(inPlaceNew, p)); lerr == nil {
				err = fmt.Errorf("%w: the archive holds %s at its top", ErrUnsafe, p)
			}
		}
	}
	if err != nil {
		_ = dir.RemoveAll(inPlaceNew)
		return Result{}, err
	}
	if err := dir.Mkdir(inPlaceOld, 0o700); err != nil {
		_ = dir.RemoveAll(inPlaceNew)
		return Result{}, err
	}
	current, err := names(dir, ".")
	if err != nil {
		return Result{}, err
	}
	var moved []string
	undo := func(cause error) error {
		var errs []error
		for _, n := range moved {
			errs = append(errs, dir.Rename(n, path.Join(inPlaceNew, n)))
		}
		back, err := names(dir, inPlaceOld)
		errs = append(errs, err)
		for _, n := range back {
			errs = append(errs, dir.Rename(path.Join(inPlaceOld, n), n))
		}
		errs = append(errs, dir.RemoveAll(inPlaceNew), dir.Remove(inPlaceOld))
		return errors.Join(append([]error{cause}, errs...)...)
	}
	for _, n := range current {
		if n == inPlaceNew || n == inPlaceOld {
			continue
		}
		if err := dir.Rename(n, path.Join(inPlaceOld, n)); err != nil {
			return Result{}, undo(err)
		}
	}
	fresh, err := names(dir, inPlaceNew)
	if err != nil {
		return Result{}, undo(err)
	}
	for _, n := range fresh {
		if err := dir.Rename(path.Join(inPlaceNew, n), n); err != nil {
			return Result{}, undo(err)
		}
		moved = append(moved, n)
	}
	if err := dir.Remove(inPlaceNew); err != nil {
		return res, err
	}
	return res, dir.RemoveAll(inPlaceOld)
}

// names lists the entries of folder p below root.
func names(root *os.Root, p string) ([]string, error) {
	d, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

// ExtractInto checks the archive f, named name, then unpacks it into dest.
func ExtractInto(f *os.File, name string, dest *os.Root, lim Limits) (Result, error) {
	if _, err := check(f, name, lim, false); err != nil {
		return Result{}, err
	}
	return unpack(f, name, dest, lim, "")
}

// swap puts staging in target's place, keeping target's permissions, and moves target to old.
func swap(root *os.Root, target, staging, old string) error {
	fi, err := root.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return root.Rename(staging, target)
	case err != nil:
		return err
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a folder", ErrUnsafe, target)
	}
	if err := root.Chmod(staging, fi.Mode().Perm()); err != nil {
		return err
	}
	if err := root.Rename(target, old); err != nil {
		return err
	}
	if err := root.Rename(staging, target); err != nil {
		if rerr := root.Rename(old, target); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	return nil
}

func unpack(f *os.File, archive string, dest *os.Root, lim Limits, wrapper string) (Result, error) {
	res := Result{Unwrapped: wrapper}
	err := walk(f, archive, func(e entry) error {
		n, err := entryName(e.name)
		if err == nil {
			n = strip(n, wrapper)
		}
		if err != nil || n == "" || e.kind == kindSkip {
			return err
		}
		if dir := path.Dir(n); dir != "." {
			if err := dest.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		switch e.kind {
		case kindDir:
			res.Dirs++
			return dest.MkdirAll(n, 0o755)
		case kindLink:
			if err := removeExisting(dest, n); err != nil {
				return err
			}
			res.Links++
			return dest.Symlink(e.link, n)
		}
		if err := removeExisting(dest, n); err != nil {
			return err
		}
		written, err := writeFile(dest, n, e, lim.MaxBytes-res.Bytes)
		res.Bytes += written
		res.Files++
		return err
	})
	return res, err
}

// removeExisting removes a file or link at name, so a new entry never writes through an old link;
// a folder in the way is an error.
func removeExisting(dest *os.Root, name string) error {
	fi, err := dest.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%w: %s is a folder on the server and a file in the archive", ErrUnsafe, name)
	}
	return dest.Remove(name)
}

func writeFile(dest *os.Root, name string, e entry, budget int64) (int64, error) {
	mode := fs.FileMode(0o644)
	if e.exec {
		mode = 0o755
	}
	out, err := dest.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return 0, err
	}
	in, err := e.open()
	if err != nil {
		_ = out.Close()
		return 0, err
	}
	// A zip entry can unpack to more than it declares, so the copy stops at the budget.
	n, err := io.Copy(out, io.LimitReader(in, budget+1))
	_ = in.Close()
	if err == nil && n > budget {
		err = fmt.Errorf("%w: more than the size limit once unpacked", ErrUnsafe)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = dest.Chmod(name, mode)
	}
	if err == nil && !e.modTime.IsZero() {
		err = dest.Chtimes(name, e.modTime, e.modTime)
	}
	return n, err
}

// Create packs the folders include, relative to the vhost directory root, into a new tar.gz
// at out. Links are stored as links; sockets and other special files are left out.
func Create(root *os.Root, include []string, out string) (Result, error) {
	return CreateIn(root, Roots, include, out)
}

// CreateIn packs the include folders, each in roots, into out as Create does.
func CreateIn(root *os.Root, roots, include []string, out string) (Result, error) {
	for _, inc := range include {
		if err := CheckTargetIn(roots, inc); err != nil {
			return Result{}, err
		}
	}
	f, err := root.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Result{}, err
	}
	res, err := pack(root, include, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(out)
		return Result{}, err
	}
	return res, nil
}

func pack(root *os.Root, include []string, w io.Writer) (Result, error) {
	gz := gzip.NewWriter(w)
	res, err := tarFolders(root, include, gz)
	if err != nil {
		return res, err
	}
	return res, gz.Close()
}

// WriteTar writes the folders include, relative to the vhost directory root, to w as a plain
// tar stream, as Create packs them. Snapshot reads it.
func WriteTar(root *os.Root, include []string, w io.Writer) (Result, error) {
	return WriteTarIn(root, Roots, include, w)
}

// WriteTarIn is WriteTar for folders in roots.
func WriteTarIn(root *os.Root, roots, include []string, w io.Writer) (Result, error) {
	for _, inc := range include {
		if err := CheckTargetIn(roots, inc); err != nil {
			return Result{}, err
		}
	}
	return tarFolders(root, include, w)
}

// WriteBackupTar writes a backup folder's files and database dumps, below FilesDir and DBDir
// of root, to w as a plain tar stream, for an owner to download.
func WriteBackupTar(root *os.Root, w io.Writer) (Result, error) {
	return tarFolders(root, []string{FilesDir, DBDir}, w)
}

func tarFolders(root *os.Root, include []string, w io.Writer) (Result, error) {
	var res Result
	tw := tar.NewWriter(w)
	for _, inc := range include {
		if _, err := root.Lstat(inc); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := fs.WalkDir(root.FS(), inc, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			link := ""
			switch {
			case fi.Mode()&fs.ModeSymlink != 0:
				if link, err = root.Readlink(p); err != nil {
					return err
				}
				res.Links++
			case fi.IsDir():
				res.Dirs++
			case fi.Mode().IsRegular():
				res.Files++
			default:
				return nil
			}
			h, err := tar.FileInfoHeader(fi, link)
			if err != nil {
				return err
			}
			h.Name, h.Uid, h.Gid, h.Uname, h.Gname = p, 0, 0, "", ""
			if fi.IsDir() {
				h.Name += "/"
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			in, err := root.Open(p)
			if err != nil {
				return err
			}
			n, err := io.Copy(tw, in)
			_ = in.Close()
			res.Bytes += n
			return err
		})
		if err != nil {
			return res, err
		}
	}
	return res, tw.Close()
}
