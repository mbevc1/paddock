package ops

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/mbevc1/paddock/internal/validate"
)

func TestHostFSDumps(t *testing.T) {
	f, calls := testFS(t)
	me := os.Getuid()
	if err := os.Mkdir(filepath.Join(f.Root, BaseWWW, "v00001"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ListDumps(BaseWWW, "v00001", me); err != nil || len(got) != 0 {
		t.Fatalf("missing dumps directory = %v, %v", got, err)
	}

	out, err := f.CreateDump(BaseWWW, "v00001", "shop.sql.gz", me)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.WriteString("dump"); err != nil {
		t.Fatal(err)
	}
	out.Close()
	if !slices.Contains(*calls, chownCall{"v00001/dumps", me, me}) || !slices.Contains(*calls, chownCall{"shop.sql.gz", me, me}) {
		t.Errorf("the new directory and dump were not given to the vhost: %v", *calls)
	}
	if fi, err := os.Stat(filepath.Join(f.Root, BaseWWW, "v00001/dumps/shop.sql.gz")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("dump = %v, %v", fi, err)
	}
	if _, err := f.CreateDump(BaseWWW, "v00001", "shop.sql.gz", me); !errors.Is(err, fs.ErrExist) {
		t.Errorf("creating an existing dump: %v", err)
	}

	writeLog(t, f, "v00001/dumps/notes.txt", "x")
	got, err := f.ListDumps(BaseWWW, "v00001", me)
	if err != nil || len(got) != 1 || got[0].Name != "shop.sql.gz" || got[0].Size != 4 {
		t.Errorf("ListDumps = %+v, %v", got, err)
	}

	in, err := f.OpenDump(BaseWWW, "v00001", "shop.sql.gz", me)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(in)
	in.Close()
	if string(b) != "dump" {
		t.Errorf("read %q", b)
	}

	if err := f.RemoveDump(BaseWWW, "v00001", "shop.sql.gz", me); err != nil {
		t.Fatal(err)
	}
	if _, err := f.OpenDump(BaseWWW, "v00001", "shop.sql.gz", me); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("opening a removed dump: %v", err)
	}
}

func TestHostFSDumpRefusals(t *testing.T) {
	f, _ := testFS(t)
	me := os.Getuid()
	secret := writeLog(t, f, "v00002/dumps/b.sql", "B's data")
	dumps := filepath.Dir(writeLog(t, f, "v00001/dumps/ok.sql", "a"))

	for name, plant := range map[string]func(string) error{
		"symlink.sql":  func(p string) error { return os.Symlink(secret, p) },
		"hardlink.sql": func(p string) error { return os.Link(secret, p) },
		"fifo.sql":     func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		if err := plant(filepath.Join(dumps, name)); err != nil {
			t.Fatal(err)
		}
		if file, err := f.OpenDump(BaseWWW, "v00001", name, me); err == nil {
			file.Close()
			t.Errorf("%s was opened", name)
		}
	}
	if got, err := f.ListDumps(BaseWWW, "v00001", me); err != nil || len(got) != 2 {
		t.Errorf("ListDumps lists only regular files: %+v, %v", got, err)
	}
	if file, err := f.OpenDump(BaseWWW, "v00001", "ok.sql", me+1); err == nil {
		file.Close()
		t.Error("a dump owned by another user was opened")
	}
	if file, err := f.OpenDump(BaseWWW, "v00001", "../v00002/dumps/b.sql", me); !errors.Is(err, validate.ErrInvalid) {
		if file != nil {
			file.Close()
		}
		t.Errorf("a path as a dump name: %v", err)
	}

	for _, name := range []string{"symlink.sql", "fifo.sql"} {
		if err := f.DeleteDump(BaseWWW, "v00001", name, me); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("deleting %s: %v", name, err)
		}
	}
	if err := f.DeleteDump(BaseWWW, "v00001", "ok.sql", me+1); !errors.Is(err, validate.ErrInvalid) {
		t.Errorf("deleting a dump owned by another user: %v", err)
	}
	if err := f.DeleteDump(BaseWWW, "v00001", "gone.sql", me); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("deleting a missing dump: %v", err)
	}
	if err := f.DeleteDump(BaseWWW, "v00001", "ok.sql", me); err != nil {
		t.Errorf("deleting a dump: %v", err)
	}
	if _, err := os.Lstat(secret); err != nil {
		t.Errorf("another vhost's dump is gone: %v", err)
	}

	if err := os.RemoveAll(dumps); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../v00002/dumps", dumps); err != nil {
		t.Fatal(err)
	}
	if file, err := f.OpenDump(BaseWWW, "v00001", "b.sql", me); err == nil {
		file.Close()
		t.Error("read through a symlinked dumps directory")
	}
	if file, err := f.CreateDump(BaseWWW, "v00001", "new.sql", me); err == nil {
		file.Close()
		t.Error("wrote through a symlinked dumps directory")
	}
	if _, err := os.Lstat(filepath.Join(f.Root, BaseWWW, "v00002/dumps/new.sql")); err == nil {
		t.Error("a dump landed in another vhost")
	}
}
