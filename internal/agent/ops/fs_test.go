package ops

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/validate"
)

type chownCall struct {
	name     string
	uid, gid int
}

func testFS(t *testing.T) (*HostFS, *[]chownCall) {
	t.Helper()
	root := t.TempDir()
	for _, base := range []string{BaseWWW, BaseJail, BaseFPMRun, BaseArchive} {
		if err := os.MkdirAll(filepath.Join(root, base), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	info := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(info, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []chownCall
	return &HostFS{
		Root:      root,
		MountInfo: info,
		Chown: func(_ *os.Root, name string, uid, gid int) error {
			calls = append(calls, chownCall{name, uid, gid})
			return nil
		},
		ChownFile: func(f *os.File, uid, gid int) error {
			calls = append(calls, chownCall{f.Name(), uid, gid})
			return nil
		},
	}, &calls
}

func TestHostFSMkdirAndRemove(t *testing.T) {
	f, calls := testFS(t)
	if err := f.Mkdir(BaseWWW, "v00012", 0o700, 1000000012, 1000000012); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(BaseWWW, "v00012/public", 0o750, 1000000012, 1000000012); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(BaseWWW, "v00012", 0o700, 1000000012, 1000000012); err != nil {
		t.Errorf("Mkdir on an existing directory: %v", err)
	}
	fi, err := os.Stat(filepath.Join(f.Root, BaseWWW, "v00012", "public"))
	if err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("public mode = %v, %v", fi.Mode().Perm(), err)
	}
	if len(*calls) != 3 || (*calls)[1] != (chownCall{"v00012/public", 1000000012, 1000000012}) {
		t.Errorf("chown calls = %v", *calls)
	}
	if ok, err := f.Exists(BaseWWW, "v00012/public"); !ok || err != nil {
		t.Errorf("Exists = %v, %v", ok, err)
	}

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(f.Root, BaseWWW, "v00012", "public", "escape")); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(BaseWWW, "v00012/public/escape/new", 0o700, 1, 1); err == nil {
		t.Error("Mkdir followed a symlink out of the base")
	}
	if err := f.RemoveTree(BaseWWW, "v00012"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("RemoveTree reached through a symlink: %v", err)
	}
	if ok, _ := f.Exists(BaseWWW, "v00012"); ok {
		t.Error("tree still present")
	}
	if err := f.RemoveTree(BaseWWW, "v00012"); err != nil {
		t.Errorf("removing a missing tree: %v", err)
	}
}

func TestHostFSRefusals(t *testing.T) {
	f, _ := testFS(t)
	for _, rel := range []string{"", ".", "..", "../etc", "/etc", "a/../../b", "a\x00b"} {
		if err := f.Mkdir(BaseWWW, rel, 0o700, 1, 1); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("Mkdir(%q) = %v", rel, err)
		}
		if err := f.RemoveTree(BaseWWW, rel); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("RemoveTree(%q) = %v", rel, err)
		}
	}
	if err := f.Mkdir("/etc", "x", 0o700, 1, 1); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("Mkdir outside the bases = %v", err)
	}

	if err := f.Mkdir(BaseJail, "v00012", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(BaseJail, "v00012/site", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(f.Root, BaseJail, "v00012", "site")
	line := "36 35 98:0 /srv/www/v00012 " + site + " rw,relatime shared:1 - xfs /dev/vdb rw\n"
	if err := os.WriteFile(f.MountInfo, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveTree(BaseJail, "v00012"); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("RemoveTree over a mount = %v", err)
	}
	if ok, _ := f.Exists(BaseJail, "v00012/site"); !ok {
		t.Error("jail removed despite the mount")
	}
}

func TestUnescapeMount(t *testing.T) {
	if got := unescapeMount(`/srv/a\040b\134c`); got != `/srv/a b\c` {
		t.Errorf("unescapeMount = %q", got)
	}
}

func TestHostFSPruneOlder(t *testing.T) {
	f, _ := testFS(t)
	dir := filepath.Join(f.Root, BaseArchive)
	now := time.Now()
	for name, age := range map[string]time.Duration{"old.tar.gz": 8 * 24 * time.Hour, "new.tar.gz": time.Hour} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.PruneOlder(BaseArchive, now.Add(-7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.tar.gz")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old archive kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.tar.gz")); err != nil {
		t.Errorf("new archive removed: %v", err)
	}
}

func TestHostFSSymlink(t *testing.T) {
	f, _ := testFS(t)
	if err := f.Mkdir(BaseJail, "v00001", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"usr/bin", "usr/bin", "usr/sbin"} {
		if err := f.Symlink(BaseJail, "v00001/bin", target); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.Readlink(filepath.Join(f.Root, BaseJail, "v00001", "bin")); err != nil || got != "usr/sbin" {
		t.Errorf("link = %q, %v", got, err)
	}
	if err := f.Mkdir(BaseJail, "v00001/etc", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink(BaseJail, "v00001/etc", "/etc"); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("replacing a directory = %v", err)
	}
}

func writeLog(t *testing.T, f *HostFS, rel, body string) string {
	t.Helper()
	p := filepath.Join(f.Root, BaseWWW, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostFSTail(t *testing.T) {
	f, _ := testFS(t)
	me := os.Getuid()
	writeLog(t, f, "v00001/logs/error.log", "one\ntwo\nthree\n")
	if got, cut, pos, err := f.Tail(BaseWWW, "v00001/logs/error.log", me, 1024); err != nil || cut || string(got) != "one\ntwo\nthree\n" || pos.Offset != 14 || pos.Inode == 0 {
		t.Errorf("whole file = %q, %v, %+v, %v", got, cut, pos, err)
	}
	if got, cut, _, err := f.Tail(BaseWWW, "v00001/logs/error.log", me, 8); err != nil || !cut || string(got) != "three\n" {
		t.Errorf("tail starts at a whole line: %q, %v, %v", got, cut, err)
	}
	if got, cut, pos, err := f.Tail(BaseWWW, "v00001/logs/missing.log", me, 1024); err != nil || cut || got != nil || pos != (LogPos{}) {
		t.Errorf("missing file = %q, %v, %+v, %v", got, cut, pos, err)
	}
	writeLog(t, f, "v00001/logs/php-error.log", "done\nhalf")
	if _, _, pos, err := f.Tail(BaseWWW, "v00001/logs/php-error.log", me, 1024); err != nil || pos.Offset != 5 {
		t.Errorf("a line being written is read again: %+v, %v", pos, err)
	}
}

func TestHostFSReadAfter(t *testing.T) {
	f, _ := testFS(t)
	me := os.Getuid()
	p := writeLog(t, f, "v00001/logs/access.log", "a\nb\n")
	_, _, pos, err := f.Tail(BaseWWW, "v00001/logs/access.log", me, 1024)
	if err != nil {
		t.Fatal(err)
	}
	read := func(pos LogPos, limit int64) LogRead {
		t.Helper()
		got, err := f.ReadAfter(BaseWWW, "v00001/logs/access.log", me, pos, limit)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read(pos, 1024); got.Data != nil || got.Next != pos || got.Rotated || got.Skipped {
		t.Errorf("nothing new = %+v", got)
	}
	appendLog := func(s string) {
		t.Helper()
		file, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if _, err := file.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	appendLog("c\nd")
	got := read(pos, 1024)
	if string(got.Data) != "c\n" || got.Next.Offset != 6 || got.Rotated || got.Skipped {
		t.Errorf("a new line and half of one = %+v", got)
	}
	appendLog("\n")
	if again := read(got.Next, 1024); string(again.Data) != "d\n" || again.Next.Offset != 8 {
		t.Errorf("the finished line = %+v", again)
	}
	appendLog("eeee\nffff\ngggg\n")
	if got := read(LogPos{Inode: pos.Inode, Offset: 8}, 8); string(got.Data) != "gggg\n" || !got.Skipped || got.Next.Offset != 23 {
		t.Errorf("more than the limit = %+v", got)
	}

	// logrotate's create mode renames the log, so the new one gets another inode.
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if got := read(pos, 1024); got.Data != nil || got.Next != (LogPos{}) || !got.Rotated {
		t.Errorf("a log moved away = %+v", got)
	}
	writeLog(t, f, "v00001/logs/access.log", "new\n")
	if got := read(pos, 1024); string(got.Data) != "new\n" || !got.Rotated || got.Next.Inode == 0 || got.Next.Offset != 4 {
		t.Errorf("a rotated log = %+v", got)
	}
	if got := read(LogPos{}, 1024); string(got.Data) != "new\n" || got.Rotated {
		t.Errorf("a log that did not exist before = %+v", got)
	}
	cut, err := f.ReadAfter(BaseWWW, "v00001/logs/access.log", me, LogPos{Inode: read(LogPos{}, 1024).Next.Inode, Offset: 99}, 1024)
	if err != nil || string(cut.Data) != "new\n" || !cut.Rotated {
		t.Errorf("a log cut shorter = %+v, %v", cut, err)
	}
}

func TestHostFSTailRefusals(t *testing.T) {
	f, _ := testFS(t)
	me := os.Getuid()
	other := writeLog(t, f, "v00002/private/secret", "B's secret\n")
	writeLog(t, f, "v00001/logs/access.log", "a\n")
	logs := filepath.Join(f.Root, BaseWWW, "v00001/logs")

	if err := os.Symlink("../../v00002/private/secret", filepath.Join(logs, "error.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(logs, "php-error.log")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(logs, "php-fpm.log"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"v00001/logs/error.log", "v00001/logs/php-error.log", "v00001/logs/php-fpm.log"} {
		if got, _, _, err := f.Tail(BaseWWW, rel, me, 1024); err == nil {
			t.Errorf("%s was read: %q", rel, got)
		}
		if got, err := f.ReadAfter(BaseWWW, rel, me, LogPos{}, 1024); err == nil {
			t.Errorf("%s was read after a position: %q", rel, got.Data)
		}
	}
	if got, _, _, err := f.Tail(BaseWWW, "v00001/logs/access.log", me+1, 1024); err == nil {
		t.Errorf("a file owned by another user was read: %q", got)
	}
	if got, err := f.ReadAfter(BaseWWW, "v00001/logs/access.log", me+1, LogPos{}, 1024); err == nil {
		t.Errorf("a file owned by another user was read after a position: %q", got.Data)
	}
}

func TestHostFSEnsureDirLeavesAnExistingDirectory(t *testing.T) {
	hfs, chowns := testFS(t)
	if err := hfs.EnsureDir(BaseJail, "v00001", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(hfs.Root, BaseJail, "v00001")
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 || !slices.Contains(*chowns, chownCall{"v00001", 0, 0}) {
		t.Fatalf("created = %v, %v, chowns %v", fi, err, *chowns)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	*chowns = nil
	if err := hfs.EnsureDir(BaseJail, "v00001", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 || len(*chowns) != 0 {
		t.Errorf("existing = %v, %v, chowns %v; want it left alone", fi, err, *chowns)
	}
	if err := os.WriteFile(filepath.Join(hfs.Root, BaseJail, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hfs.EnsureDir(BaseJail, "file", 0o755, 0, 0); err == nil {
		t.Error("a file was accepted as a directory")
	}
	if err := hfs.EnsureDir(BaseJail, "../etc", 0o755, 0, 0); err == nil {
		t.Error("a path outside the base was accepted")
	}
}
