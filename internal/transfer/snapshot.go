package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/validate"
)

// The backup layout (§17.1): a backup folder, or an export unpacked, holds ManifestName,
// SettingsName, the vhost's folders below FilesDir and one dump per database below DBDir.
const (
	ManifestName = "manifest.json"
	SettingsName = "settings.json"
	FilesDir     = "files"
	DBDir        = "db"
	// ManifestFormat is the layout version a manifest records.
	ManifestFormat = 1
	// maxManifestBytes bounds a manifest read; one listing DefaultLimits.MaxEntries files is
	// far smaller.
	maxManifestBytes = 256 << 20
)

// Backup kinds: a full copy, or a delta holding what changed since its base.
const (
	KindFull  = "full"
	KindDelta = "delta"
)

// Entry types of a manifest.
const (
	EntryDir  = "dir"
	EntryFile = "file"
	EntryLink = "link"
)

// FileEntry is one folder, file or link below FilesDir.
type FileEntry struct {
	Path  string    `json:"path"`
	Type  string    `json:"type"`
	Size  int64     `json:"size,omitempty"`
	Exec  bool      `json:"exec,omitempty"`
	MTime time.Time `json:"mtime"`
	Link  string    `json:"link,omitempty"`
}

// Manifest describes a backup folder or an export. It is written last, so a folder without one
// is incomplete and is never restored from.
type Manifest struct {
	Format  int       `json:"format"`
	Kind    string    `json:"kind"`
	VhostN  int       `json:"vhost_n"`
	VhostID string    `json:"vhost_id"`
	Created time.Time `json:"created"`
	Host    string    `json:"host"`
	Version string    `json:"version"`
	// Library is the owner account whose library a library backup holds; its files then lie
	// below that one folder, and VhostN and VhostID are empty.
	Library string `json:"library,omitempty"`
	// Base names the backup or export a delta builds on.
	Base      string      `json:"base,omitempty"`
	Files     []FileEntry `json:"files"`
	Databases []string    `json:"databases,omitempty"`
}

func unsafef(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUnsafe}, args...)...)
}

// inRoots reports whether a path lies in one of roots.
func inRoots(roots []string, p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return slices.Contains(roots, first)
}

// isOwnerAccount reports an owner account name, which names that owner's library folder.
func isOwnerAccount(s string) bool {
	n, err := strconv.ParseInt(strings.TrimPrefix(s, "o"), 10, 64)
	if err != nil {
		return false
	}
	name, _, err := validate.OwnerAccount(n)
	return err == nil && name == s
}

// roots returns the folders the manifest's files may lie in.
func (m Manifest) roots() []string {
	if m.Library != "" {
		return []string{m.Library}
	}
	return Roots
}

// check refuses a manifest whose fields could name something outside its vhost.
func (m Manifest) check() error {
	if m.Format != ManifestFormat {
		return unsafef("manifest format %d is not %d", m.Format, ManifestFormat)
	}
	switch m.Kind {
	case KindFull:
		if m.Base != "" {
			return unsafef("a full backup names a base")
		}
	case KindDelta:
		if !safeSegment(m.Base) {
			return unsafef("a delta names no valid base")
		}
	default:
		return unsafef("manifest kind %q", m.Kind)
	}
	if m.Library != "" {
		if !isOwnerAccount(m.Library) || m.VhostN != 0 || m.VhostID != "" || len(m.Databases) > 0 {
			return unsafef("manifest names library %q with a vhost or databases", m.Library)
		}
	} else if n, err := validate.VhostID(m.VhostID); err != nil || n != m.VhostN {
		return unsafef("manifest names vhost %q as number %d", m.VhostID, m.VhostN)
	}
	roots := m.roots()
	for _, f := range m.Files {
		if p, err := entryName(f.Path); err != nil || p != f.Path || p == "" || !inRoots(roots, p) {
			return unsafef("manifest lists %q", f.Path)
		}
		if f.Size < 0 {
			return unsafef("manifest gives %q a negative size", f.Path)
		}
		switch f.Type {
		case EntryDir, EntryFile:
			if f.Link != "" {
				return unsafef("manifest gives %q a link target", f.Path)
			}
		case EntryLink:
			if err := checkLink(f.Path, f.Link); err != nil {
				return err
			}
		default:
			return unsafef("manifest gives %q type %q", f.Path, f.Type)
		}
	}
	for _, d := range m.Databases {
		suffix, ok := strings.CutPrefix(d, m.VhostID+"_")
		if name, err := validate.DatabaseName(m.VhostID, suffix); !ok || err != nil || name != d {
			return unsafef("manifest lists database %q", d)
		}
	}
	return nil
}

// WriteManifest checks m and writes it into dir below root, replacing any earlier one in one
// rename. A zero Format is taken as ManifestFormat.
func WriteManifest(root *os.Root, dir string, m Manifest) error {
	if m.Format == 0 {
		m.Format = ManifestFormat
	}
	if err := m.check(); err != nil {
		return err
	}
	return writeManifestUnchecked(root, dir, m)
}

func writeManifestUnchecked(root *os.Root, dir string, m Manifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path.Join(dir, ManifestName+".tmp")
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, path.Join(dir, ManifestName))
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}

// ReadManifest reads and checks the manifest of dir below root. A folder without one fails
// with fs.ErrNotExist.
func ReadManifest(root *os.Root, dir string) (Manifest, error) {
	f, err := root.Open(path.Join(dir, ManifestName))
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, maxManifestBytes))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, unsafef("reading %s: %v", ManifestName, err)
	}
	return m, m.check()
}

// Previous is the backup a new one may hard-link unchanged files to: its folder below the
// same root and the files its manifest lists.
type Previous struct {
	Dir   string
	Files []FileEntry
}

// SnapshotResult is what Snapshot wrote. Files counts linked files too, Bytes only the bytes
// copied, and Linked the files hard-linked to the previous backup.
type SnapshotResult struct {
	Result
	Linked int `json:"linked"`
	// Entries list every folder, file and link written, for the manifest.
	Entries []FileEntry `json:"-"`
}

// Snapshot writes the tar stream r, as WriteTar makes it, into dir/FilesDir below root, which
// it creates. A file whose path, size, mtime and exec bit match the previous backup's, and
// whose copy there is still intact, is hard-linked to that copy rather than written.
//
// The stream comes from a process running as the vhost's user, so it gets Extract's checks,
// and an entry below a link it holds is refused. A failed snapshot leaves an incomplete
// folder, without a manifest, for the caller to remove.
func Snapshot(r io.Reader, root *os.Root, dir string, prev *Previous, lim Limits) (SnapshotResult, error) {
	return SnapshotIn(r, root, dir, Roots, prev, lim)
}

// SnapshotIn is Snapshot for a stream whose entries lie in roots.
func SnapshotIn(r io.Reader, root *os.Root, dir string, roots []string, prev *Previous, lim Limits) (SnapshotResult, error) {
	s, err := newSnapshotter(root, dir, roots, prev, lim)
	if err != nil {
		return SnapshotResult{}, err
	}
	defer s.close()
	err = walkTar(r, s.add)
	return s.res, err
}

// snapshotter writes tar entries below dir/FilesDir with Snapshot's checks.
type snapshotter struct {
	root      *os.Root
	dest      *os.Root
	files     string
	prevFiles string
	earlier   map[string]FileEntry
	roots     []string
	lim       Limits
	res       SnapshotResult
	seen      map[string]bool
	links     map[string]bool
	entries   int
	total     int64
}

func newSnapshotter(root *os.Root, dir string, roots []string, prev *Previous, lim Limits) (*snapshotter, error) {
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := path.Join(dir, FilesDir)
	if err := root.Mkdir(files, 0o700); err != nil {
		return nil, err
	}
	dest, err := root.OpenRoot(files)
	if err != nil {
		return nil, err
	}
	s := &snapshotter{root: root, dest: dest, files: files, earlier: map[string]FileEntry{}, roots: roots, lim: lim,
		seen: map[string]bool{}, links: map[string]bool{}}
	if prev != nil {
		s.prevFiles = path.Join(prev.Dir, FilesDir)
		for _, f := range prev.Files {
			s.earlier[f.Path] = f
		}
	}
	return s, nil
}

func (s *snapshotter) close() { _ = s.dest.Close() }

func (s *snapshotter) add(e entry) error {
	if e.kind == kindSkip {
		return nil
	}
	n, err := entryName(e.name)
	if err != nil || n == "" {
		return err
	}
	if !inRoots(s.roots, n) {
		return unsafef("entry %q is outside %s", e.name, strings.Join(s.roots, " and "))
	}
	if s.seen[n] {
		return unsafef("entry %q appears twice", n)
	}
	s.seen[n] = true
	for p := path.Dir(n); p != "."; p = path.Dir(p) {
		if s.links[p] {
			return unsafef("entry %q lies below the link %q", n, p)
		}
	}
	s.entries++
	s.total += e.size
	if s.entries > s.lim.MaxEntries {
		return unsafef("more than %d entries", s.lim.MaxEntries)
	}
	if s.total > s.lim.MaxBytes {
		return unsafef("more than %d MB", s.lim.MaxBytes>>20)
	}
	if d := path.Dir(n); d != "." {
		if err := s.dest.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	fe := FileEntry{Path: n, MTime: e.modTime.UTC()}
	switch e.kind {
	case kindDir:
		fe.Type = EntryDir
		s.res.Dirs++
		err = s.dest.MkdirAll(n, 0o755)
	case kindLink:
		if err := checkLink(n, e.link); err != nil {
			return err
		}
		fe.Type, fe.Link = EntryLink, e.link
		s.links[n] = true
		s.res.Links++
		err = s.dest.Symlink(e.link, n)
	default:
		fe.Type, fe.Size, fe.Exec = EntryFile, e.size, e.exec
		s.res.Files++
		var linked bool
		linked, err = linkEarlier(s.root, s.prevFiles, s.files, s.earlier[n], fe)
		if linked {
			s.res.Linked++
		} else if err == nil {
			if s.lim.MaxWrite > 0 && s.res.Bytes+e.size > s.lim.MaxWrite {
				return fmt.Errorf("%w: %s would pass %d MB", ErrSpace, n, s.lim.MaxWrite>>20)
			}
			var written int64
			written, err = writeFile(s.dest, n, e, e.size)
			s.res.Bytes += written
		}
	}
	s.res.Entries = append(s.res.Entries, fe)
	return err
}

// linkEarlier hard-links now to the previous backup's copy when the previous manifest lists
// the same file and the copy on disk still matches it, so a damaged or altered copy is never
// carried forward.
func linkEarlier(root *os.Root, prevFiles, files string, was, now FileEntry) (bool, error) {
	if prevFiles == "" || was.Type != EntryFile || was.Size != now.Size || was.Exec != now.Exec || !was.MTime.Equal(now.MTime) {
		return false, nil
	}
	old := path.Join(prevFiles, now.Path)
	// A copy that cannot be read is not linked; the file is written afresh instead.
	fi, statErr := root.Lstat(old)
	intact := statErr == nil && fi.Mode().IsRegular() && fi.Size() == now.Size && fi.ModTime().Equal(now.MTime) &&
		(fi.Mode().Perm()&0o111 != 0) == now.Exec
	if !intact {
		return false, nil
	}
	return true, root.Link(old, path.Join(files, now.Path))
}
