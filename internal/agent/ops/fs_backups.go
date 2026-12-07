package ops

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mbevc1/paddock/internal/validate"
)

// ServerBackupDir is the folder of a backup location that holds the server backups (§17.4).
const ServerBackupDir = "server"

// linkTest is the file a location check writes and hard-links.
const linkTest = ".paddock-link-test"

func (f *HostFS) hostPath(p string) string {
	root := f.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, p)
}

// noLinksIn refuses a path with a component that is a symlink or not a folder. missingOK lets
// a tail of the path not exist yet.
func (f *HostFS) noLinksIn(loc string, missingOK bool) error {
	cur := f.hostPath("/")
	for _, seg := range strings.Split(loc[1:], "/") {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if missingOK && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is a link or a file, not a folder", validate.ErrInvalid, strings.TrimPrefix(cur, f.Root))
		}
	}
	return nil
}

// PrepareBackupLocation checks a backup location on the host, creating it if needed, and opens
// it: no component of the path is a symlink, the folder is root's with mode 0700 and holds only
// backup folders, and its filesystem allows hard links (§17.2).
func (f *HostFS) PrepareBackupLocation(loc string) (*os.Root, error) {
	if err := validate.BackupLocation(loc); err != nil {
		return nil, err
	}
	if err := f.noLinksIn(loc, true); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(f.hostPath(loc), 0o700); err != nil {
		return nil, err
	}
	// Checked again now that every component exists, so none was swapped for a link meanwhile.
	if err := f.noLinksIn(loc, false); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(f.hostPath(loc))
	if err != nil {
		return nil, err
	}
	if err := checkLocation(f, root, loc); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

func checkLocation(f *HostFS, root *os.Root, loc string) error {
	fi, err := root.Stat(".")
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !f.owns(st.Uid, 0) {
		return fmt.Errorf("%w: backup location %s is not root's", validate.ErrInvalid, loc)
	}
	if err := root.Chmod(".", 0o700); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := validate.VhostID(name); err != nil && name != ServerBackupDir && name != ExportDir && !isLibraryFolder(name) &&
			!strings.HasPrefix(name, linkTest) {
			return fmt.Errorf("%w: backup location %s holds %q, which is not a backup", validate.ErrInvalid, loc, name)
		}
	}
	for _, n := range []string{linkTest, linkTest + "2"} {
		if err := root.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := root.WriteFile(linkTest, nil, 0o600); err != nil {
		return err
	}
	defer func() { _ = root.Remove(linkTest) }()
	if err := root.Link(linkTest, linkTest+"2"); err != nil {
		return fmt.Errorf("%w: the filesystem of %s does not allow hard links", validate.ErrInvalid, loc)
	}
	return root.Remove(linkTest + "2")
}
