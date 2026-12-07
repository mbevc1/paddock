package transfer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// item is one archive entry a test builds.
type item struct {
	name, body, link string
	typ              byte
	mode             int64
}

func file(name, body string) item { return item{name: name, body: body, typ: tar.TypeReg, mode: 0o644} }

// vhost returns an os.Root over a temp vhost directory with public (0750) and transfer.
func vhost(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"public", "private", "transfer"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root, dir
}

func writeTar(t *testing.T, dir, name string, gz bool, items ...item) {
	t.Helper()
	var buf bytes.Buffer
	var w = &buf
	var tw *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(w)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(w)
	}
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
	if zw != nil {
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "transfer", name), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeZip(t *testing.T, dir, name string, items ...item) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, it := range items {
		h := &zip.FileHeader{Name: it.name, Method: zip.Deflate, Modified: time.Unix(1700000000, 0)}
		mode := fs.FileMode(it.mode)
		switch it.typ {
		case tar.TypeDir:
			mode |= fs.ModeDir
		case tar.TypeSymlink:
			mode |= fs.ModeSymlink
			it.body = it.link
		}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(it.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "transfer", name), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func site() []item {
	return []item{
		{name: "./", typ: tar.TypeDir, mode: 0o755},
		file("index.php", "<?php echo 1;"),
		{name: "bin/run.sh", body: "#!/bin/sh\n", typ: tar.TypeReg, mode: 0o4755},
		{name: "assets/", typ: tar.TypeDir, mode: 0o700},
		file("assets/app.css", "body{}"),
		{name: "latest.css", link: "assets/app.css", typ: tar.TypeSymlink, mode: 0o777},
	}
}

func TestExtractMerge(t *testing.T) {
	for _, archive := range []string{"site.tar.gz", "site.zip", "site.tar"} {
		t.Run(archive, func(t *testing.T) {
			root, dir := vhost(t)
			switch archive {
			case "site.zip":
				writeZip(t, dir, archive, site()...)
			default:
				writeTar(t, dir, archive, strings.HasSuffix(archive, ".gz"), site()...)
			}
			pub := filepath.Join(dir, "public")
			if err := os.WriteFile(filepath.Join(pub, "keep.txt"), []byte("kept"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pub, "index.php"), []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := Extract(root, "transfer/"+archive, "public", Options{}, DefaultLimits)
			if err != nil {
				t.Fatal(err)
			}
			if res.Files != 3 || res.Links != 1 || res.Bytes != int64(len("<?php echo 1;#!/bin/sh\nbody{}")) {
				t.Errorf("result = %+v", res)
			}
			if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" || read(t, filepath.Join(pub, "keep.txt")) != "kept" {
				t.Error("merge did not overwrite index.php and keep keep.txt")
			}
			if fi, _ := os.Stat(filepath.Join(pub, "bin/run.sh")); fi == nil || fi.Mode().Perm() != 0o755 || fi.Mode()&fs.ModeSetuid != 0 {
				t.Errorf("run.sh mode = %v, want 0755 without setuid", fi.Mode())
			}
			if fi, _ := os.Stat(filepath.Join(pub, "index.php")); fi == nil || fi.Mode().Perm() != 0o644 || !fi.ModTime().Equal(time.Unix(1700000000, 0)) {
				t.Errorf("index.php = %v %v", fi.Mode(), fi.ModTime())
			}
			if l, err := os.Readlink(filepath.Join(pub, "latest.css")); err != nil || l != "assets/app.css" {
				t.Errorf("link = %q, %v", l, err)
			}
			if fi, _ := os.Stat(pub); fi.Mode().Perm() != 0o750 {
				t.Errorf("public mode changed to %v", fi.Mode().Perm())
			}
		})
	}
}

func TestExtractBzip2(t *testing.T) {
	root, dir := vhost(t)
	// A tar.bz2 holding index.php, made with Python's tarfile; Go has no bzip2 writer.
	b, err := hex.DecodeString("425a6839314159265359df5b7dfe000079fb80ca1040005001778c80807e61de500808200075114d3d26d4d0d0d0f4801931065118868d0d000681a479a0248202e520821b074c18e42c80420bd304354ef50c0553a4006a2006242893b272c92d24ad68509cf650492f8b61030ea31a3d7fd39c9d179240fc5dc914e142437d6df7f8")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "transfer/site.tar.bz2"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(root, "transfer/site.tar.bz2", "public/shop", Options{}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "public/shop/index.php")); got != "<?php echo \"bz2\";\n" {
		t.Errorf("index.php = %q", got)
	}
}

func TestExtractReplace(t *testing.T) {
	root, dir := vhost(t)
	writeTar(t, dir, "site.tar.gz", true, site()...)
	pub := filepath.Join(dir, "public")
	if err := os.WriteFile(filepath.Join(pub, "stale.php"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(root, "transfer/site.tar.gz", "public", Options{Replace: true}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(pub, "stale.php")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("replace kept a file the archive does not have")
	}
	if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" {
		t.Error("replace did not unpack the archive")
	}
	if fi, _ := os.Stat(pub); fi.Mode().Perm() != 0o750 {
		t.Errorf("public mode = %v, want the old 0750", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".paddock-") {
			t.Errorf("left %s behind", e.Name())
		}
	}

	writeTar(t, dir, "bad.tar", false, file("ok.php", "x"), file("../escape.php", "x"))
	if _, err := Extract(root, "transfer/bad.tar", "public", Options{Replace: true}, DefaultLimits); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("bad archive: %v", err)
	}
	if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" {
		t.Error("a refused archive changed the target")
	}
	if _, err := os.Stat(filepath.Join(dir, "public.paddock-new")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a refused archive left a staging folder")
	}
}

// An in-place replace keeps the target folder itself, which may be a mount point or carry its
// own disk quota project, and swaps only what it holds.
func TestExtractReplaceInPlace(t *testing.T) {
	root, dir := vhost(t)
	writeTar(t, dir, "site.tar.gz", true, site()...)
	pub := filepath.Join(dir, "public")
	if err := os.MkdirAll(filepath.Join(pub, "old/deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pub, "stale.php"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(root, "transfer/site.tar.gz", "public", Options{Replace: true, InPlace: true}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(pub)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0o750 {
		t.Errorf("the target folder was replaced: %v, %v", after, err)
	}
	if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" {
		t.Error("replace did not unpack the archive")
	}
	entries, _ := os.ReadDir(pub)
	for _, e := range entries {
		if e.Name() == "stale.php" || e.Name() == "old" || strings.Contains(e.Name(), ".paddock-") {
			t.Errorf("left %s behind", e.Name())
		}
	}

	for name, items := range map[string][]item{
		"unsafe":         {file("ok.php", "x"), file("../escape.php", "x")},
		"staging inside": {file(".paddock-new/x.php", "x")},
		"old inside":     {file(".paddock-old", "x")},
	} {
		writeTar(t, dir, "bad.tar", false, items...)
		if _, err := Extract(root, "transfer/bad.tar", "public", Options{Replace: true, InPlace: true}, DefaultLimits); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: %v, want ErrUnsafe", name, err)
		}
		if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" {
			t.Errorf("%s: a refused archive changed the target", name)
		}
		if entries, _ := os.ReadDir(pub); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), ".paddock-") }) {
			t.Errorf("%s: a refused archive left a staging folder", name)
		}
	}
}

func TestExtractRefusesUnsafeArchives(t *testing.T) {
	for name, items := range map[string][]item{
		"parent":         {file("../x.php", "x")},
		"nested parent":  {file("a/../../x.php", "x")},
		"absolute":       {file("/etc/cron.d/x", "x")},
		"backslash":      {file(`..\x.php`, "x")},
		"absolute link":  {{name: "l", link: "/etc/passwd", typ: tar.TypeSymlink}},
		"escaping link":  {{name: "a/l", link: "../../x", typ: tar.TypeSymlink}},
		"hard link":      {{name: "h", link: "index.php", typ: tar.TypeLink}},
		"char device":    {{name: "zero", typ: tar.TypeChar}},
		"fifo":           {{name: "pipe", typ: tar.TypeFifo}},
		"bad then good":  {file("../x.php", "x"), file("ok.php", "x")},
		"good then link": {file("ok.php", "x"), {name: "l", link: "/", typ: tar.TypeSymlink}},
	} {
		t.Run(name, func(t *testing.T) {
			root, dir := vhost(t)
			writeTar(t, dir, "bad.tar", false, items...)
			if _, err := Extract(root, "transfer/bad.tar", "public", Options{}, DefaultLimits); !errors.Is(err, ErrUnsafe) {
				t.Errorf("Extract = %v, want ErrUnsafe", err)
			}
			if entries, _ := os.ReadDir(filepath.Join(dir, "public")); len(entries) != 0 {
				t.Errorf("a refused archive wrote %v", entries)
			}
		})
	}
}

func TestExtractLimits(t *testing.T) {
	root, dir := vhost(t)
	writeTar(t, dir, "many.tar", false, file("a", "1"), file("b", "2"), file("c", "3"))
	if _, err := Extract(root, "transfer/many.tar", "public", Options{}, Limits{MaxEntries: 2, MaxBytes: 1 << 20}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("too many entries: %v", err)
	}
	writeTar(t, dir, "big.tar", false, file("a", strings.Repeat("x", 100)))
	if _, err := Extract(root, "transfer/big.tar", "public", Options{}, Limits{MaxEntries: 10, MaxBytes: 50}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("too large: %v", err)
	}

	// A zip whose entry declares 10 bytes but inflates to a megabyte.
	data := bytes.Repeat([]byte("A"), 1<<20)
	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.BestCompression)
	_, _ = fw.Write(data)
	_ = fw.Close()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "bomb.txt", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(data),
		CompressedSize64: uint64(comp.Len()), UncompressedSize64: 10})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(comp.Bytes())
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "transfer/bomb.zip"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// archive/zip stops reading at the declared size, so the bomb fails there.
	if _, err := Extract(root, "transfer/bomb.zip", "private", Options{}, Limits{MaxEntries: 10, MaxBytes: 4096}); err == nil {
		t.Error("a zip lying about its size was extracted")
	}
	if fi, err := os.Stat(filepath.Join(dir, "private/bomb.txt")); err == nil && fi.Size() > 10 {
		t.Errorf("the bomb wrote %d bytes", fi.Size())
	}
}

func TestExtractNeverWritesThroughALink(t *testing.T) {
	root, dir := vhost(t)
	outside := filepath.Join(dir, "private/secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../private/secret.txt", filepath.Join(dir, "public/index.php")); err != nil {
		t.Fatal(err)
	}
	writeTar(t, dir, "site.tar", false, file("index.php", "new"))
	if _, err := Extract(root, "transfer/site.tar", "public", Options{}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if read(t, outside) != "secret" {
		t.Error("extraction wrote through an existing link")
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "public/index.php")); fi == nil || !fi.Mode().IsRegular() {
		t.Error("the link was not replaced by the archive's file")
	}

	if err := os.Mkdir(filepath.Join(dir, "public/folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTar(t, dir, "clash.tar", false, file("folder", "x"))
	if _, err := Extract(root, "transfer/clash.tar", "public", Options{}, DefaultLimits); !errors.Is(err, ErrUnsafe) {
		t.Errorf("a file over a folder: %v", err)
	}
}

func wrapped() []item {
	return []item{
		{name: "./", typ: tar.TypeDir, mode: 0o755},
		{name: "./wordpress/", typ: tar.TypeDir, mode: 0o755},
		file("./wordpress/index.php", "<?php echo 1;"),
		file("wordpress/wp-admin/admin.php", "admin"),
		{name: "wordpress/latest.php", link: "index.php", typ: tar.TypeSymlink, mode: 0o777},
	}
}

func TestExtractUnwrap(t *testing.T) {
	for _, archive := range []string{"wp.tar.gz", "wp.zip"} {
		t.Run(archive, func(t *testing.T) {
			root, dir := vhost(t)
			if archive == "wp.zip" {
				writeZip(t, dir, archive, wrapped()...)
			} else {
				writeTar(t, dir, archive, true, wrapped()...)
			}
			res, err := Extract(root, "transfer/"+archive, "public", Options{Unwrap: true}, DefaultLimits)
			if err != nil {
				t.Fatal(err)
			}
			if res.Unwrapped != "wordpress" || res.Files != 2 || res.Links != 1 {
				t.Errorf("result = %+v", res)
			}
			pub := filepath.Join(dir, "public")
			if read(t, filepath.Join(pub, "index.php")) != "<?php echo 1;" || read(t, filepath.Join(pub, "wp-admin/admin.php")) != "admin" {
				t.Error("the wrapper's contents did not land in public")
			}
			if l, err := os.Readlink(filepath.Join(pub, "latest.php")); err != nil || l != "index.php" {
				t.Errorf("link = %q, %v", l, err)
			}
			if _, err := os.Stat(filepath.Join(pub, "wordpress")); !errors.Is(err, fs.ErrNotExist) {
				t.Error("the wrapper folder was created")
			}
		})
	}
}

func TestExtractUnwrapLeavesOtherArchivesAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		items []item
		want  string
	}{
		"two folders":       {[]item{file("a/x.php", "x"), file("b/y.php", "y")}, "a/x.php"},
		"file beside":       {[]item{file("index.php", "x"), file("a/y.php", "y")}, "index.php"},
		"one file":          {[]item{file("index.php", "x")}, "index.php"},
		"empty folder":      {[]item{{name: "empty/", typ: tar.TypeDir, mode: 0o755}}, "empty"},
		"link at the top":   {[]item{file("a/x.php", "x"), {name: "a", link: "b", typ: tar.TypeSymlink}}, "a/x.php"},
		"no implicit merge": {[]item{file("wp/x.php", "x"), file("wpx/y.php", "y")}, "wpx/y.php"},
	} {
		t.Run(name, func(t *testing.T) {
			root, dir := vhost(t)
			writeTar(t, dir, "site.tar", false, tc.items...)
			res, err := Extract(root, "transfer/site.tar", "public", Options{Unwrap: true}, DefaultLimits)
			if name == "link at the top" {
				// Unwrapped, the link would vanish; kept, it clashes with the folder.
				if err == nil {
					t.Fatal("a link over a folder was extracted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if res.Unwrapped != "" {
				t.Errorf("unwrapped %q", res.Unwrapped)
			}
			if _, err := os.Lstat(filepath.Join(dir, "public", tc.want)); err != nil {
				t.Errorf("%s: %v", tc.want, err)
			}
		})
	}

	root, dir := vhost(t)
	writeTar(t, dir, "wp.tar.gz", true, wrapped()...)
	res, err := Extract(root, "transfer/wp.tar.gz", "public", Options{}, DefaultLimits)
	if err != nil || res.Unwrapped != "" {
		t.Fatalf("without Unwrap: %+v, %v", res, err)
	}
	if read(t, filepath.Join(dir, "public/wordpress/index.php")) != "<?php echo 1;" {
		t.Error("without Unwrap the wrapper folder was not kept")
	}
}

func TestExtractUnwrapChecksLinksWhereTheyLand(t *testing.T) {
	root, dir := vhost(t)
	// Inside the archive the link points at w/index.php; unwrapped it would point above public.
	writeTar(t, dir, "w.tar", false, file("w/index.php", "x"), item{name: "w/l", link: "../w/index.php", typ: tar.TypeSymlink})
	if _, err := Extract(root, "transfer/w.tar", "public", Options{Unwrap: true}, DefaultLimits); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Extract = %v, want ErrUnsafe", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "public")); len(entries) != 0 {
		t.Errorf("a refused archive wrote %v", entries)
	}
	if _, err := Extract(root, "transfer/w.tar", "public", Options{}, DefaultLimits); err != nil {
		t.Errorf("kept wrapped, the link stays inside: %v", err)
	}
}

func TestExtractUnwrapReplace(t *testing.T) {
	root, dir := vhost(t)
	writeTar(t, dir, "wp.tar.gz", true, wrapped()...)
	if err := os.WriteFile(filepath.Join(dir, "public/stale.php"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(root, "transfer/wp.tar.gz", "public", Options{Replace: true, Unwrap: true}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "public"))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "index.php,latest.php,wp-admin" {
		t.Errorf("public holds %v", names)
	}
}

func TestCheckTarget(t *testing.T) {
	for _, ok := range []string{"public", "private", "public/shop", "private/app/storage", "public/.well-known"} {
		if err := CheckTarget(ok); err != nil {
			t.Errorf("CheckTarget(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "logs", "tmp", "/public", "public/", "public/../private", "public/./x", "transfer", "dumps", "publicx"} {
		if err := CheckTarget(bad); !errors.Is(err, ErrUnsafe) {
			t.Errorf("CheckTarget(%q) = %v, want ErrUnsafe", bad, err)
		}
	}
}

func TestCreateRoundTrip(t *testing.T) {
	root, dir := vhost(t)
	writeTar(t, dir, "site.tar.gz", true, site()...)
	if _, err := Extract(root, "transfer/site.tar.gz", "public", Options{}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private/config.php"), []byte("cfg"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Create(root, []string{"public", "private"}, "transfer/export.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 4 || res.Links != 1 {
		t.Errorf("export = %+v", res)
	}
	if _, err := Create(root, []string{"public"}, "transfer/export.tar.gz"); err == nil {
		t.Error("export overwrote an existing file")
	}
	if _, err := Create(root, []string{"logs"}, "transfer/other.tar.gz"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("exporting logs: %v", err)
	}

	other, otherDir := vhost(t)
	b, _ := os.ReadFile(filepath.Join(dir, "transfer/export.tar.gz"))
	if err := os.WriteFile(filepath.Join(otherDir, "transfer/export.tar.gz"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(other, "transfer/export.tar.gz", "public", Options{}, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	// The export holds public/ and private/, so it unpacks into folders of those names.
	if read(t, filepath.Join(otherDir, "public/public/index.php")) != "<?php echo 1;" ||
		read(t, filepath.Join(otherDir, "public/private/config.php")) != "cfg" {
		t.Error("the export did not round-trip")
	}
	if l, err := os.Readlink(filepath.Join(otherDir, "public/public/latest.css")); err != nil || l != "assets/app.css" {
		t.Errorf("link after the round trip = %q, %v", l, err)
	}
}

func TestExtractIntoOtherRoots(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"o00003", "transfer"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	writeTar(t, dir, "lib.tar.gz", true, file("vendor/autoload.php", "<?php"))
	opt := Options{Roots: []string{"o00003"}}
	if _, err := Extract(root, "transfer/lib.tar.gz", "public", opt, DefaultLimits); !errors.Is(err, ErrUnsafe) {
		t.Errorf("extract outside the given roots: %v", err)
	}
	if _, err := Extract(root, "transfer/lib.tar.gz", "o00003", opt, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "o00003/vendor/autoload.php")); err != nil || string(b) != "<?php" {
		t.Errorf("extracted file = %q, %v", b, err)
	}
	if _, err := CreateIn(root, []string{"o00003"}, []string{"o00003"}, "transfer/out.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(root, []string{"o00003"}, "transfer/bad.tar.gz"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Create packed a folder outside the vhost roots: %v", err)
	}
}
