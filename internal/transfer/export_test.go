package transfer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// fullBackup snapshots siteRoot into dir with one database dump and a manifest.
func fullBackup(t *testing.T, dest *os.Root, bdir, dir string) Manifest {
	t.Helper()
	site, _ := siteRoot(t)
	res := snapshotOf(t, site, dest, dir, nil)
	if err := os.MkdirAll(filepath.Join(bdir, dir, DBDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, dir, DBDir, "v00012_app.sql.gz"), []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, dir, SettingsName), []byte(`{"id":"v00012"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := Manifest{Kind: KindFull, VhostN: 12, VhostID: "v00012", Created: time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC),
		Host: "web2", Version: "0.19.0", Files: res.Entries, Databases: []string{"v00012_app"}}
	if err := WriteManifest(dest, dir, m); err != nil {
		t.Fatal(err)
	}
	return m
}

// untar reads an export's entries in order, with the bodies of regular files.
func untar(t *testing.T, r io.Reader) ([]*tar.Header, map[string]string) {
	t.Helper()
	gz, err := gzip.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var hs []*tar.Header
	bodies := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return hs, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, h)
		if h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			bodies[h.Name] = string(b)
		}
	}
}

func TestWriteExport(t *testing.T) {
	dest, bdir := backups(t)
	want := fullBackup(t, dest, bdir, "b1")
	var buf bytes.Buffer
	m, err := WriteExport(dest, "b1", []byte(`{"id":"v00012","secret":1}`), &buf)
	if err != nil {
		t.Fatal(err)
	}
	if m.VhostID != "v00012" || len(m.Files) != len(want.Files) {
		t.Errorf("manifest = %+v", m)
	}
	hs, bodies := untar(t, &buf)
	var names []string
	modes := map[string]int64{}
	for _, h := range hs {
		names = append(names, h.Name)
		modes[h.Name] = h.Mode
	}
	if names[0] != SettingsName || names[len(names)-1] != ManifestName {
		t.Errorf("entries = %q, want settings first and the manifest last", names)
	}
	for _, n := range []string{"files/public/", "files/public/index.php", "files/private/config.php", "files/public/latest.css", "db/v00012_app.sql.gz"} {
		if !slices.Contains(names, n) {
			t.Errorf("export lacks %s: %q", n, names)
		}
	}
	if bodies[SettingsName] != `{"id":"v00012","secret":1}` {
		t.Errorf("settings = %q, want the given settings, not the folder's", bodies[SettingsName])
	}
	if bodies["files/public/index.php"] != "<?php echo 1;" || bodies["db/v00012_app.sql.gz"] != "dump" {
		t.Errorf("bodies = %q", bodies)
	}
	if modes["files/public/bin/build.sh"] != 0o755 || modes["files/public/index.php"] != 0o644 {
		t.Errorf("modes = %o, %o", modes["files/public/bin/build.sh"], modes["files/public/index.php"])
	}
}

func TestWriteExportRefuses(t *testing.T) {
	dest, bdir := backups(t)
	fullBackup(t, dest, bdir, "b1")
	if err := os.WriteFile(filepath.Join(bdir, "b1/files/public/index.php"), []byte("changed since the backup"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteExport(dest, "b1", nil, io.Discard); !errors.Is(err, ErrUnsafe) {
		t.Errorf("a file that no longer matches the manifest: %v, want ErrUnsafe", err)
	}

	m := fullBackup(t, dest, bdir, "b2")
	m.Kind, m.Base = KindDelta, "b1"
	if err := WriteManifest(dest, "b2", m); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteExport(dest, "b2", nil, io.Discard); !errors.Is(err, ErrUnsafe) {
		t.Errorf("a delta: %v, want ErrUnsafe", err)
	}

	fullBackup(t, dest, bdir, "b3")
	if err := os.Remove(filepath.Join(bdir, "b3/db/v00012_app.sql.gz")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(bdir, "b3/db/v00012_app.sql.gz")); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteExport(dest, "b3", nil, io.Discard); !errors.Is(err, ErrUnsafe) {
		t.Errorf("a dump that is a link: %v, want ErrUnsafe", err)
	}
}
