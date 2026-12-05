package transfer

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"time"
)

// WriteExport packs the full backup in dir below root into w as a gzip-compressed tar of the
// backup layout (§17.1): settings in place of the folder's settings.json, the files and links
// the manifest lists, each database's dump, and the manifest last. The manifest drives what is
// read, so the folder may hold nothing else, and a file whose size no longer matches it fails
// the export.
func WriteExport(root *os.Root, dir string, settings []byte, w io.Writer) (Manifest, error) {
	m, err := ReadManifest(root, dir)
	if err != nil {
		return Manifest{}, err
	}
	if m.Kind != KindFull {
		return Manifest{}, unsafef("only a full backup is exported, not a %s", m.Kind)
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	if err := writeBytes(tw, SettingsName, settings, m.Created); err != nil {
		return Manifest{}, err
	}
	for _, f := range m.Files {
		name := path.Join(FilesDir, f.Path)
		switch f.Type {
		case EntryDir:
			err = tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: f.MTime})
		case EntryLink:
			err = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: f.Link, Mode: 0o777, ModTime: f.MTime})
		case EntryFile:
			mode := int64(0o644)
			if f.Exec {
				mode = 0o755
			}
			err = writeFileFrom(tw, root, path.Join(dir, name), name, f.Size, mode, f.MTime)
		}
		if err != nil {
			return Manifest{}, err
		}
	}
	for _, d := range m.Databases {
		name := path.Join(DBDir, d+".sql.gz")
		if err := writeFileFrom(tw, root, path.Join(dir, name), name, -1, 0o600, m.Created); err != nil {
			return Manifest{}, err
		}
	}
	body, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	if err := writeBytes(tw, ManifestName, body, m.Created); err != nil {
		return Manifest{}, err
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	return m, gz.Close()
}

func writeBytes(tw *tar.Writer, name string, body []byte, mtime time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body)), ModTime: mtime}); err != nil {
		return err
	}
	_, err := tw.Write(body)
	return err
}

// writeFileFrom copies the regular file src below root into tw as name. A size of -1 takes the
// file's own; any other must match it.
func writeFileFrom(tw *tar.Writer, root *os.Root, src, name string, size, mode int64, mtime time.Time) error {
	fi, err := root.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return unsafef("%s is not a regular file", name)
	}
	if size < 0 {
		size = fi.Size()
	} else if fi.Size() != size {
		return unsafef("%s is %d bytes, its manifest says %d", name, fi.Size(), size)
	}
	f, err := root.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: size, ModTime: mtime}); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, size); err != nil {
		return fmt.Errorf("copying %s: %w", name, err)
	}
	return nil
}
