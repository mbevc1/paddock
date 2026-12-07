package transfer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// exportOf returns an export of a full backup made by fullBackup.
func exportOf(t *testing.T) (*bytes.Buffer, Manifest) {
	t.Helper()
	dest, bdir := backups(t)
	m := fullBackup(t, dest, bdir, "b1")
	var buf bytes.Buffer
	if _, err := WriteExport(dest, "b1", []byte(`{"id":"v00012"}`), &buf); err != nil {
		t.Fatal(err)
	}
	return &buf, m
}

func gzipOf(t *testing.T, b *bytes.Buffer) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	if _, err := gz.Write(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestUnpackExportRoundTrip(t *testing.T) {
	buf, want := exportOf(t)
	dest, dir := backups(t)
	m, settings, err := UnpackExport(buf, dest, "in", DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if string(settings) != `{"id":"v00012"}` || m.VhostID != "v00012" || len(m.Files) != len(want.Files) {
		t.Errorf("unpacked manifest %+v, settings %s", m, settings)
	}
	if read(t, filepath.Join(dir, "in/files/public/index.php")) != "<?php echo 1;" ||
		read(t, filepath.Join(dir, "in/db/v00012_app.sql.gz")) != "dump" || read(t, filepath.Join(dir, "in", SettingsName)) != `{"id":"v00012"}` {
		t.Error("the unpacked folder lacks the export's files")
	}
	if l, err := os.Readlink(filepath.Join(dir, "in/files/public/latest.css")); err != nil || l != "css/app.css" {
		t.Errorf("link = %q, %v", l, err)
	}
	if got, err := ReadManifest(dest, "in"); err != nil || len(got.Files) != len(want.Files) {
		t.Errorf("the unpacked folder is not a backup: %v", err)
	}
}

// craftedExport writes items as an export, with a manifest listing files and databases.
func craftedExport(t *testing.T, m Manifest, items ...item) *bytes.Buffer {
	t.Helper()
	m.Format, m.Kind, m.VhostN, m.VhostID = ManifestFormat, KindFull, 12, "v00012"
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	all := append([]item{file(SettingsName, "{}")}, items...)
	return gzipOf(t, tarOf(t, append(all, file(ManifestName, string(b)))...))
}

func TestUnpackExportRefuses(t *testing.T) {
	mtime := time.Unix(1700000000, 0).UTC()
	index := FileEntry{Path: "public/index.php", Type: EntryFile, Size: 3, MTime: mtime}
	for name, export := range map[string]*bytes.Buffer{
		"settings not first": gzipOf(t, tarOf(t, file("files/public/index.php", "abc"), file(SettingsName, "{}"))),
		"no manifest":        gzipOf(t, tarOf(t, file(SettingsName, "{}"), file("files/public/index.php", "abc"))),
		"entry after the manifest": func() *bytes.Buffer {
			b, _ := json.Marshal(Manifest{Format: ManifestFormat, Kind: KindFull, VhostN: 12, VhostID: "v00012", Files: []FileEntry{index}})
			return gzipOf(t, tarOf(t, file(SettingsName, "{}"), file("files/public/index.php", "abc"), file(ManifestName, string(b)), file("files/public/x", "x")))
		}(),
		"a file the manifest lacks": craftedExport(t, Manifest{Files: []FileEntry{index}},
			file("files/public/index.php", "abc"), file("files/public/extra.php", "x")),
		"a file of another size":   craftedExport(t, Manifest{Files: []FileEntry{index}}, file("files/public/index.php", "abcd")),
		"a path out of the vhost":  craftedExport(t, Manifest{}, file("files/../../etc/cron.d/x", "x")),
		"a file outside the roots": craftedExport(t, Manifest{}, file("files/logs/x", "x")),
		"a link out of the vhost": craftedExport(t, Manifest{},
			item{name: "files/public/up", link: "../../../etc", typ: tar.TypeSymlink, mode: 0o777}),
		"a dump the manifest lacks": craftedExport(t, Manifest{Files: []FileEntry{index}},
			file("files/public/index.php", "abc"), file("db/v00012_app.sql.gz", "dump")),
		"a dump with a path":    craftedExport(t, Manifest{}, file("db/../../x.sql.gz", "dump")),
		"files after the dumps": craftedExport(t, Manifest{Databases: []string{"v00012_app"}}, file("db/v00012_app.sql.gz", "dump"), file("files/public/index.php", "abc")),
		"an unknown entry":      craftedExport(t, Manifest{}, file("etc/passwd", "x")),
		"not gzip":              tarOf(t, file(SettingsName, "{}")),
	} {
		dest, _ := backups(t)
		if _, _, err := UnpackExport(export, dest, "in", DefaultLimits); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: %v, want ErrUnsafe", name, err)
		}
	}
}

func TestUnpackExportStopsAtItsWriteBudget(t *testing.T) {
	buf, _ := exportOf(t)
	dest, _ := backups(t)
	lim := DefaultLimits
	lim.MaxWrite = 20
	if _, _, err := UnpackExport(buf, dest, "in", lim); !errors.Is(err, ErrSpace) {
		t.Errorf("an export larger than the write budget: %v, want ErrSpace", err)
	}
}

// A library's export names its library in its settings, so its files below that folder are
// taken, and the manifest must name the same library.
func TestUnpackExportOfALibrary(t *testing.T) {
	lib := Manifest{Format: ManifestFormat, Kind: KindFull, Library: "o00003", Created: time.Unix(1700000000, 0).UTC(),
		Files: []FileEntry{{Path: "o00003", Type: EntryDir, MTime: time.Unix(1700000000, 0).UTC()},
			{Path: "o00003/a.php", Type: EntryFile, Size: 1, MTime: time.Unix(1700000000, 0).UTC()}}}
	stream := func(settings string, m Manifest) *bytes.Buffer {
		t.Helper()
		body, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, it := range []item{file(SettingsName, settings), {name: "files/o00003", typ: tar.TypeDir, mode: 0o755},
			file("files/o00003/a.php", "x"), file(ManifestName, string(body))} {
			h := &tar.Header{Name: it.name, Typeflag: it.typ, Mode: it.mode, Size: int64(len(it.body)), ModTime: time.Unix(1700000000, 0)}
			if h.Typeflag == 0 {
				h.Typeflag, h.Mode = tar.TypeReg, 0o644
			}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(it.body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return gzipOf(t, &buf)
	}
	root, _ := backups(t)
	m, raw, err := UnpackExport(stream(`{"library":"o00003","owner":"acme"}`, lib), root, "ok", DefaultLimits)
	if err != nil || m.Library != "o00003" || string(raw) != `{"library":"o00003","owner":"acme"}` {
		t.Fatalf("UnpackExport = %+v, %s, %v", m, raw, err)
	}
	if got, err := root.ReadFile("ok/files/o00003/a.php"); err != nil || string(got) != "x" {
		t.Errorf("a.php = %q, %v", got, err)
	}

	vhost := lib
	vhost.Library, vhost.VhostN, vhost.VhostID = "", 3, "v00003"
	for name, tc := range map[string]struct {
		settings string
		m        Manifest
	}{
		"vhost settings":   {`{"id":"v00003"}`, lib},
		"vhost manifest":   {`{"library":"o00003"}`, vhost},
		"another library":  {`{"library":"o00004"}`, lib},
		"bad library name": {`{"library":"../x"}`, lib},
	} {
		root, _ := backups(t)
		if _, _, err := UnpackExport(stream(tc.settings, tc.m), root, "bad", DefaultLimits); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: %v, want ErrUnsafe", name, err)
		}
	}
}
