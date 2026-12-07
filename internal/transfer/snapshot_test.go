package transfer

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// siteRoot is a vhost directory holding a small site in public and private.
func siteRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	root, dir := vhost(t)
	for name, body := range map[string]string{
		"public/index.php":     "<?php echo 1;",
		"public/css/app.css":   "body{}",
		"private/config.php":   "<?php return [];",
		"public/bin/build.sh":  "#!/bin/sh\n",
		"private/empty/.gitkp": "",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "public/bin/build.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("css/app.css", filepath.Join(dir, "public/latest.css")); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

// backups returns a root for a vhost's backups.
func backups(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root, dir
}

func snapshotOf(t *testing.T, site *os.Root, dest *os.Root, dir string, prev *Previous) SnapshotResult {
	t.Helper()
	var buf bytes.Buffer
	if _, err := WriteTar(site, Roots, &buf); err != nil {
		t.Fatal(err)
	}
	res, err := Snapshot(&buf, dest, dir, prev, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSnapshotRoundTrip(t *testing.T) {
	site, _ := siteRoot(t)
	dest, bdir := backups(t)
	res := snapshotOf(t, site, dest, "one", nil)
	if res.Files != 5 || res.Links != 1 || res.Linked != 0 {
		t.Errorf("result = %+v", res.Result)
	}
	if read(t, filepath.Join(bdir, "one/files/public/index.php")) != "<?php echo 1;" ||
		read(t, filepath.Join(bdir, "one/files/private/config.php")) != "<?php return [];" {
		t.Error("files were not copied")
	}
	if fi, _ := os.Stat(filepath.Join(bdir, "one/files/public/bin/build.sh")); fi == nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("build.sh lost its exec bit: %v", fi)
	}
	if l, err := os.Readlink(filepath.Join(bdir, "one/files/public/latest.css")); err != nil || l != "css/app.css" {
		t.Errorf("link = %q, %v", l, err)
	}
	if fi, _ := os.Stat(filepath.Join(bdir, "one")); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("backup folder mode = %v, want 0700", fi)
	}

	m := Manifest{Kind: KindFull, VhostN: 12, VhostID: "v00012", Created: time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC),
		Host: "host", Version: "0.13.0", Files: res.Entries, Databases: []string{"v00012_app"}}
	if err := WriteManifest(dest, "one", m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadManifest(dest, "one")
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != ManifestFormat || got.VhostID != "v00012" || len(got.Files) != len(res.Entries) || got.Databases[0] != "v00012_app" {
		t.Errorf("manifest = %+v", got)
	}
	var index FileEntry
	for _, f := range got.Files {
		if f.Path == "public/index.php" {
			index = f
		}
	}
	if index.Type != EntryFile || index.Size != int64(len("<?php echo 1;")) || index.MTime.IsZero() {
		t.Errorf("index.php entry = %+v", index)
	}
	if fi, _ := os.Stat(filepath.Join(bdir, "one", ManifestName)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("manifest mode = %v, want 0600", fi)
	}
}

func TestSnapshotLinksUnchangedFiles(t *testing.T) {
	site, sdir := siteRoot(t)
	dest, bdir := backups(t)
	first := snapshotOf(t, site, dest, "one", nil)
	prev := &Previous{Dir: "one", Files: first.Entries}

	later := time.Now().Add(time.Hour).Truncate(time.Second)
	index := filepath.Join(sdir, "public/index.php")
	if err := os.WriteFile(index, []byte("<?php echo 2;"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(index, later, later); err != nil {
		t.Fatal(err)
	}
	second := snapshotOf(t, site, dest, "two", prev)
	if second.Linked != 4 || second.Files != 5 || second.Bytes != int64(len("<?php echo 2;")) {
		t.Errorf("second = %+v (linked %d)", second.Result, second.Linked)
	}
	same := func(name string) bool {
		a, _ := os.Stat(filepath.Join(bdir, "one/files", name))
		b, _ := os.Stat(filepath.Join(bdir, "two/files", name))
		return a != nil && b != nil && os.SameFile(a, b)
	}
	if !same("public/css/app.css") || !same("private/config.php") {
		t.Error("unchanged files were copied, not linked")
	}
	if same("public/index.php") {
		t.Error("a changed file was linked")
	}
	if read(t, filepath.Join(bdir, "one/files/public/index.php")) != "<?php echo 1;" {
		t.Error("the new backup changed the old one")
	}

	if err := os.RemoveAll(filepath.Join(bdir, "one")); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(bdir, "two/files/public/css/app.css")) != "body{}" {
		t.Error("removing the older backup emptied the newer one")
	}
}

// A previous manifest may not match the files it lists; a file is linked only when the copy on
// disk is a regular file of the listed size.
func TestSnapshotChecksWhatItLinks(t *testing.T) {
	site, _ := siteRoot(t)
	dest, bdir := backups(t)
	first := snapshotOf(t, site, dest, "one", nil)
	prev := &Previous{Dir: "one", Files: first.Entries}
	if err := os.Remove(filepath.Join(bdir, "one/files/public/index.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, "one/files/private/config.php"), []byte("changed in place"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(bdir, "one/files/public/css/app.css")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(bdir, "one/files/public/css/app.css")); err != nil {
		t.Fatal(err)
	}
	second := snapshotOf(t, site, dest, "two", prev)
	if second.Linked != 2 {
		t.Errorf("linked %d files, want only the two intact ones", second.Linked)
	}
	for name, want := range map[string]string{
		"public/index.php":   "<?php echo 1;",
		"private/config.php": "<?php return [];",
		"public/css/app.css": "body{}",
	} {
		if got := read(t, filepath.Join(bdir, "two/files", name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestSnapshotRefusesUnsafeStreams(t *testing.T) {
	link := func(name, target string) item { return item{name: name, link: target, typ: tar.TypeSymlink} }
	dir := func(name string) item { return item{name: name, typ: tar.TypeDir, mode: 0o755} }
	for name, items := range map[string][]item{
		"outside the roots": {file("etc/passwd", "x")},
		"parent":            {file("public/../../x", "x")},
		"absolute":          {file("/public/x", "x")},
		"under a link":      {dir("public/"), link("public/l", "css"), file("public/l/x", "x")},
		"twice":             {file("public/x", "a"), file("public/x", "b")},
		"escaping link":     {link("public/l", "../../etc")},
		"hard link":         {{name: "public/h", link: "public/x", typ: tar.TypeLink}},
		"device":            {{name: "public/zero", typ: tar.TypeChar}},
	} {
		t.Run(name, func(t *testing.T) {
			dest, _ := backups(t)
			if _, err := Snapshot(tarOf(t, items...), dest, "one", nil, DefaultLimits); !errors.Is(err, ErrUnsafe) {
				t.Errorf("Snapshot = %v, want ErrUnsafe", err)
			}
		})
	}

	dest, _ := backups(t)
	many := tarOf(t, file("public/a", "1"), file("public/b", "2"), file("public/c", "3"))
	if _, err := Snapshot(many, dest, "many", nil, Limits{MaxEntries: 2, MaxBytes: 1 << 20}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("too many entries: %v", err)
	}
	big := tarOf(t, file("public/a", strings.Repeat("x", 100)))
	if _, err := Snapshot(big, dest, "big", nil, Limits{MaxEntries: 10, MaxBytes: 50}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("too large: %v", err)
	}
	if _, err := Snapshot(tarOf(t, file("public/a", "1")), dest, "../out", nil, DefaultLimits); err == nil {
		t.Error("a folder outside the root was accepted")
	}
}

func TestSnapshotStopsAtItsWriteBudget(t *testing.T) {
	site, _ := siteRoot(t)
	dest, _ := backups(t)
	var buf bytes.Buffer
	if _, err := WriteTar(site, Roots, &buf); err != nil {
		t.Fatal(err)
	}
	stream := buf.Bytes()
	lim := DefaultLimits
	lim.MaxWrite = 20
	if _, err := Snapshot(bytes.NewReader(stream), dest, "one", nil, lim); !errors.Is(err, ErrSpace) {
		t.Fatalf("Snapshot over its budget = %v, want ErrSpace", err)
	}
	first, err := Snapshot(bytes.NewReader(stream), dest, "two", nil, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	// Linked files cost nothing, so a later backup of the same files fits a small budget.
	lim.MaxWrite = 1
	if _, err := Snapshot(bytes.NewReader(stream), dest, "three", &Previous{Dir: "two", Files: first.Entries}, lim); err != nil {
		t.Errorf("an unchanged site over a small budget: %v", err)
	}
}

func TestReadManifestRefusesBadManifests(t *testing.T) {
	good := Manifest{Format: ManifestFormat, Kind: KindFull, VhostN: 12, VhostID: "v00012",
		Files: []FileEntry{{Path: "public/index.php", Type: EntryFile, Size: 1}}, Databases: []string{"v00012_app"}}
	for name, edit := range map[string]func(*Manifest){
		"format":         func(m *Manifest) { m.Format = 2 },
		"kind":           func(m *Manifest) { m.Kind = "partial" },
		"vhost id":       func(m *Manifest) { m.VhostID = "../v1" },
		"number":         func(m *Manifest) { m.VhostN = 13 },
		"path":           func(m *Manifest) { m.Files[0].Path = "../etc/passwd" },
		"root":           func(m *Manifest) { m.Files[0].Path = "logs/access.log" },
		"type":           func(m *Manifest) { m.Files[0].Type = "fifo" },
		"link":           func(m *Manifest) { m.Files[0] = FileEntry{Path: "public/l", Type: EntryLink, Link: "/etc"} },
		"database":       func(m *Manifest) { m.Databases[0] = "v00013_app" },
		"delta no base":  func(m *Manifest) { m.Kind = KindDelta },
		"full with base": func(m *Manifest) { m.Base = "20261202-030000" },
		"negative size":  func(m *Manifest) { m.Files[0].Size = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			dest, bdir := backups(t)
			m := good
			m.Files = append([]FileEntry(nil), good.Files...)
			m.Databases = append([]string(nil), good.Databases...)
			edit(&m)
			if err := os.Mkdir(filepath.Join(bdir, "one"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeManifestUnchecked(dest, "one", m); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadManifest(dest, "one"); !errors.Is(err, ErrUnsafe) {
				t.Errorf("ReadManifest = %v, want ErrUnsafe", err)
			}
			if err := WriteManifest(dest, "two", m); !errors.Is(err, ErrUnsafe) {
				t.Errorf("WriteManifest = %v, want ErrUnsafe", err)
			}
		})
	}

	library := Manifest{Format: ManifestFormat, Kind: KindFull, Library: "o00003",
		Files: []FileEntry{{Path: "o00003/vendor/autoload.php", Type: EntryFile, Size: 1}}}
	for name, edit := range map[string]func(*Manifest){
		"valid":            func(*Manifest) {},
		"library name":     func(m *Manifest) { m.Library = "o3" },
		"account zero":     func(m *Manifest) { m.Library = "o00000" },
		"library and host": func(m *Manifest) { m.VhostN, m.VhostID = 12, "v00012" },
		"databases":        func(m *Manifest) { m.Databases = []string{"v00012_app"} },
		"outside":          func(m *Manifest) { m.Files[0].Path = "public/index.php" },
		"other library":    func(m *Manifest) { m.Files[0].Path = "o00004/x.php" },
	} {
		dest, bdir := backups(t)
		if err := os.Mkdir(filepath.Join(bdir, "one"), 0o700); err != nil {
			t.Fatal(err)
		}
		m := library
		m.Files = append([]FileEntry(nil), library.Files...)
		edit(&m)
		err := WriteManifest(dest, "one", m)
		if name == "valid" {
			if err != nil {
				t.Errorf("library manifest: %v", err)
			} else if got, err := ReadManifest(dest, "one"); err != nil || got.Library != "o00003" {
				t.Errorf("read back = %+v, %v", got, err)
			}
		} else if !errors.Is(err, ErrUnsafe) {
			t.Errorf("library manifest with bad %s: %v, want ErrUnsafe", name, err)
		}
	}

	dest, _ := backups(t)
	if _, err := ReadManifest(dest, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a folder without a manifest: %v, want ErrNotExist", err)
	}
}

// tarOf returns a plain tar stream of items.
func tarOf(t *testing.T, items ...item) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, it := range items {
		h := &tar.Header{Name: it.name, Typeflag: it.typ, Mode: it.mode, Size: int64(len(it.body)), Linkname: it.link,
			ModTime: time.Unix(1700000000, 0)}
		if it.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if it.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(it.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}
