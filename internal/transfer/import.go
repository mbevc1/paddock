package transfer

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// MaxSettingsBytes bounds a settings.json read from a backup or an export.
const MaxSettingsBytes = 16 << 20

// dumpName is a dump's file name below DBDir; the manifest names its vhost's databases.
var dumpName = regexp.MustCompile(`^v[0-9]{5}_[a-z0-9]{1,20}\.sql\.gz$`)

// UnpackExport writes the export r, as WriteExport makes it, into dir below root in the backup
// layout and returns its manifest and settings.json. An export comes from another server, so
// its files get Snapshot's checks, its entries must come in WriteExport's order (settings,
// files, dumps, manifest) with nothing after the manifest, and what was written must match the
// manifest exactly. A failed unpack leaves dir for the caller to remove.
func UnpackExport(r io.Reader, root *os.Root, dir string, lim Limits) (Manifest, []byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return Manifest{}, nil, unsafef("the export is not gzip-compressed: %v", err)
	}
	s, err := newSnapshotter(root, dir, Roots, nil, lim)
	if err != nil {
		return Manifest{}, nil, err
	}
	defer s.close()
	if err := root.Mkdir(path.Join(dir, DBDir), 0o700); err != nil {
		return Manifest{}, nil, err
	}

	const (
		wantSettings = iota
		inFiles
		inDumps
		done
	)
	stage := wantSettings
	var settings []byte
	var library string
	var dumps []string
	var dumpBytes int64
	err = walkTar(gz, func(e entry) error {
		if e.kind == kindSkip {
			return nil
		}
		switch {
		case stage == done:
			return unsafef("entry %q follows the manifest", e.name)
		case stage == wantSettings:
			if e.name != SettingsName || e.kind != kindFile {
				return unsafef("the export starts with %q, not %s", e.name, SettingsName)
			}
			b, err := readEntry(e, MaxSettingsBytes)
			if err != nil {
				return err
			}
			settings = b
			stage = inFiles
			// A library's export holds its files below its folder, which its settings name.
			var kind struct {
				Library string `json:"library"`
			}
			if json.Unmarshal(b, &kind) == nil && kind.Library != "" {
				if !isOwnerAccount(kind.Library) {
					return unsafef("the export names library %q", kind.Library)
				}
				library = kind.Library
				s.roots = []string{library}
			}
			return writeNew(root, path.Join(dir, SettingsName), b)
		case e.name == ManifestName:
			if e.kind != kindFile {
				return unsafef("%s is not a file", ManifestName)
			}
			b, err := readEntry(e, maxManifestBytes)
			if err != nil {
				return err
			}
			stage = done
			return writeNew(root, path.Join(dir, ManifestName), b)
		case strings.HasPrefix(e.name, FilesDir+"/"):
			if stage != inFiles {
				return unsafef("entry %q follows the database dumps", e.name)
			}
			rest := strings.TrimPrefix(e.name, FilesDir+"/")
			if strings.Trim(rest, "/") == "" {
				return nil
			}
			e.name = rest
			return s.add(e)
		case strings.HasPrefix(e.name, DBDir+"/"):
			stage = inDumps
			name := strings.TrimPrefix(e.name, DBDir+"/")
			if e.kind != kindFile || !dumpName.MatchString(name) || slices.Contains(dumps, name) {
				return unsafef("entry %q is not a database dump", e.name)
			}
			dumpBytes += e.size
			if dumpBytes > lim.MaxBytes {
				return unsafef("dumps of more than %d MB", lim.MaxBytes>>20)
			}
			if lim.MaxWrite > 0 && s.res.Bytes+dumpBytes > lim.MaxWrite {
				return fmt.Errorf("%w: %s would pass %d MB", ErrSpace, e.name, lim.MaxWrite>>20)
			}
			dumps = append(dumps, name)
			return copyNew(root, path.Join(dir, DBDir, name), e)
		default:
			return unsafef("entry %q is not part of an export", e.name)
		}
	})
	if err != nil {
		return Manifest{}, nil, err
	}
	if stage != done {
		return Manifest{}, nil, unsafef("the export ends without %s", ManifestName)
	}
	m, err := ReadManifest(root, dir)
	if err != nil {
		return Manifest{}, nil, err
	}
	if m.Kind != KindFull {
		return Manifest{}, nil, unsafef("a %s export cannot be imported on its own", m.Kind)
	}
	if m.Library != library {
		return Manifest{}, nil, unsafef("the settings name library %q, the manifest %q", library, m.Library)
	}
	if err := sameEntries(m.Files, s.res.Entries); err != nil {
		return Manifest{}, nil, err
	}
	want := make([]string, len(m.Databases))
	for i, d := range m.Databases {
		want[i] = d + ".sql.gz"
	}
	slices.Sort(want)
	slices.Sort(dumps)
	if !slices.Equal(want, dumps) {
		return Manifest{}, nil, unsafef("the dumps %q do not match the manifest's databases %q", dumps, m.Databases)
	}
	return m, settings, nil
}

// sameEntries checks that what was unpacked is what the manifest lists, no more and no less.
func sameEntries(listed, got []FileEntry) error {
	if len(listed) != len(got) {
		return unsafef("the export holds %d files, folders and links, its manifest %d", len(got), len(listed))
	}
	byPath := make(map[string]FileEntry, len(got))
	for _, g := range got {
		byPath[g.Path] = g
	}
	for _, l := range listed {
		g, ok := byPath[l.Path]
		if !ok || g.Type != l.Type || g.Size != l.Size || g.Exec != l.Exec || g.Link != l.Link || !g.MTime.Equal(l.MTime) {
			return unsafef("%s does not match its manifest entry", l.Path)
		}
	}
	return nil
}

func readEntry(e entry, maxBytes int64) ([]byte, error) {
	if e.size > maxBytes {
		return nil, unsafef("%s is larger than %d MB", e.name, maxBytes>>20)
	}
	rc, err := e.open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, e.size))
}

func writeNew(root *os.Root, name string, b []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func copyNew(root *os.Root, name string, e entry) error {
	rc, err := e.open()
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.CopyN(f, rc, e.size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != e.size {
		err = fmt.Errorf("%s: short read", name)
	}
	return err
}
