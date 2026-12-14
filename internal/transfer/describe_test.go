package transfer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"
)

func TestDescribeFileErrors(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "mkdirat", Path: "public.paddock-new", Err: syscall.EACCES}, "could not create folder public.paddock-new: permission denied"},
		{&fs.PathError{Op: "openat", Path: "public/a.php", Err: syscall.ENOSPC}, "could not open public/a.php: the disk is full"},
		{&fs.PathError{Op: "write", Path: "public/a.php", Err: syscall.EDQUOT}, "could not write public/a.php: the site's disk quota is used up"},
		{&fs.PathError{Op: "unlinkat", Path: "public/old", Err: syscall.ENOENT}, "could not remove public/old: it does not exist"},
		{&os.LinkError{Op: "renameat", Old: "public/.paddock-new/a", New: "public/a", Err: syscall.EXDEV}, "could not move public/.paddock-new/a to public/a: " + syscall.EXDEV.Error()},
		{fmt.Errorf("extracting: %w", &fs.PathError{Op: "fchownat", Path: "public/x", Err: syscall.EPERM}), "extracting: could not change the owner of public/x: operation not permitted"},
		{fmt.Errorf("%w: entry %q has an invalid path", ErrUnsafe, "../x.php"), `unsafe archive: entry "../x.php" has an invalid path`},
	} {
		if got := Describe(c.err).Error(); got != c.want {
			t.Errorf("Describe(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if Describe(nil) != nil {
		t.Error("Describe(nil) is not nil")
	}
	wrapped := &fs.PathError{Op: "mkdirat", Path: "x", Err: syscall.ENOSPC}
	if !errors.Is(Describe(wrapped), syscall.ENOSPC) {
		t.Error("Describe hides the underlying error from errors.Is")
	}
}

// os.Root names the system calls it makes, so a real failure reads mkdirat, not mkdir.
func TestDescribeARealRootError(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Mkdir("public", 0o755); err != nil {
		t.Fatal(err)
	}
	err = root.Mkdir("public", 0o755)
	if got, want := Describe(err).Error(), "could not create folder public: it already exists"; got != want {
		t.Errorf("Describe(%v) = %q, want %q", err, got, want)
	}
}
