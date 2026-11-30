package ops

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/validate"
)

// DumpsDir is the directory in each vhost, also reachable over SFTP, that database imports
// read from and exports write to.
const DumpsDir = "dumps"

// TransferDir is the directory in each vhost, also reachable over SFTP, that site archives are
// extracted from and exported to.
const TransferDir = "transfer"

// EnsureTransferDir makes the vhost's transfer directory if it is missing, owned by uid.
func (f *HostFS) EnsureTransferDir(base, vhostDir string, uid int) error {
	dir, err := f.openFolder(TransferDir, base, vhostDir, uid, true)
	if err != nil {
		return err
	}
	return dir.Close()
}

// DumpFile is a database dump in a vhost's dumps directory.
type DumpFile struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

func (f *HostFS) owns(fileUID uint32, uid int) bool {
	if f.Owns != nil {
		return f.Owns(fileUID, uid)
	}
	return int(fileUID) == uid
}

func (f *HostFS) chownFile(file *os.File, uid, gid int) error {
	if f.ChownFile != nil {
		return f.ChownFile(file, uid, gid)
	}
	return file.Chown(uid, gid)
}

// openFolder opens folder (folder or TransferDir) of the vhost directory vhostDir below base. The vhost
// owns vhostDir and could put a symlink in place of its dumps directory, so each step opens
// relative to the descriptor before it and never follows a symlink. With create, a missing
// folder is made and given to uid.
func (f *HostFS) openFolder(folder, base, vhostDir string, uid int, create bool) (*os.File, error) {
	if err := checkRel(vhostDir); err != nil || strings.Contains(vhostDir, "/") {
		return nil, fmt.Errorf("%w: vhost directory %q", validate.ErrInvalid, vhostDir)
	}
	r, err := f.open(base)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	vd, err := r.OpenFile(vhostDir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer vd.Close()
	made := false
	if create {
		switch err := unix.Mkdirat(int(vd.Fd()), folder, 0o700); {
		case err == nil:
			made = true
		case !errors.Is(err, unix.EEXIST):
			return nil, &fs.PathError{Op: "mkdir", Path: vhostDir + "/" + folder, Err: err}
		}
	}
	fd, err := unix.Openat(int(vd.Fd()), folder, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: vhostDir + "/" + folder, Err: err}
	}
	dir := os.NewFile(uintptr(fd), vhostDir+"/"+folder)
	if made {
		if err := f.chownFile(dir, uid, uid); err != nil {
			_ = dir.Close()
			return nil, err
		}
		return dir, nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = dir.Close()
		return nil, err
	}
	if !f.owns(st.Uid, uid) {
		_ = dir.Close()
		return nil, fmt.Errorf("%w: %s/%s is not owned by uid %d", validate.ErrInvalid, vhostDir, folder, uid)
	}
	return dir, nil
}

// ListDumps returns the dumps in the vhost's dumps directory: regular files owned by uid with
// a valid dump name. A missing directory holds none.
func (f *HostFS) ListDumps(base, vhostDir string, uid int) ([]DumpFile, error) {
	return f.listFolder(DumpsDir, validate.DumpFile, base, vhostDir, uid)
}

// ListArchives returns the site archives in the vhost's transfer directory, as ListDumps does.
func (f *HostFS) ListArchives(base, vhostDir string, uid int) ([]DumpFile, error) {
	return f.listFolder(TransferDir, validate.TransferFile, base, vhostDir, uid)
}

func (f *HostFS) listFolder(folder string, valid func(string) error, base, vhostDir string, uid int) ([]DumpFile, error) {
	dir, err := f.openFolder(folder, base, vhostDir, uid, false)
	if errors.Is(err, fs.ErrNotExist) {
		return []DumpFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := []DumpFile{}
	for _, name := range names {
		if valid(name) != nil {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || !f.owns(st.Uid, uid) {
			continue
		}
		out = append(out, DumpFile{Name: name, Size: st.Size, ModTime: time.Unix(st.Mtim.Unix()).UTC()})
	}
	return out, nil
}

// OpenDump opens a dump for reading. Like a log, it must be a regular file with one link,
// owned by uid.
func (f *HostFS) OpenDump(base, vhostDir, name string, uid int) (*os.File, error) {
	return f.openIn(DumpsDir, validate.DumpFile, base, vhostDir, name, uid)
}

// OpenArchive opens a site archive in the transfer directory for reading, as OpenDump does.
func (f *HostFS) OpenArchive(base, vhostDir, name string, uid int) (*os.File, error) {
	return f.openIn(TransferDir, validate.TransferFile, base, vhostDir, name, uid)
}

func (f *HostFS) openIn(folder string, valid func(string) error, base, vhostDir, name string, uid int) (*os.File, error) {
	if err := valid(name); err != nil {
		return nil, err
	}
	dir, err := f.openFolder(folder, base, vhostDir, uid, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	// O_NONBLOCK keeps a FIFO in place of the dump from stalling the open.
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = file.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !f.owns(st.Uid, uid) || st.Nlink != 1 {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %s is not a regular file owned by uid %d with one link", validate.ErrInvalid, name, uid)
	}
	return file, nil
}

// CreateDump creates a new dump owned by uid, making the dumps directory if it is missing.
// It refuses a name that exists.
func (f *HostFS) CreateDump(base, vhostDir, name string, uid int) (*os.File, error) {
	if err := validate.DumpFile(name); err != nil {
		return nil, err
	}
	dir, err := f.openFolder(DumpsDir, base, vhostDir, uid, true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &fs.PathError{Op: "create", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(fd), name)
	if err := f.chownFile(file, uid, uid); err != nil {
		_ = file.Close()
		if uerr := unix.Unlinkat(int(dir.Fd()), name, 0); uerr != nil {
			return nil, errors.Join(err, uerr)
		}
		return nil, err
	}
	return file, nil
}

// RemoveDump deletes a dump, such as an export that did not finish.
func (f *HostFS) RemoveDump(base, vhostDir, name string, uid int) error {
	if err := validate.DumpFile(name); err != nil {
		return err
	}
	dir, err := f.openFolder(DumpsDir, base, vhostDir, uid, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil {
		return &fs.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}

// DeleteDump deletes a dump the owner asked to remove. Like ListDumps, it touches only a
// regular file owned by uid.
func (f *HostFS) DeleteDump(base, vhostDir, name string, uid int) error {
	return f.deleteIn(DumpsDir, validate.DumpFile, base, vhostDir, name, uid)
}

// DeleteArchive deletes a site archive from the transfer directory, as DeleteDump does.
func (f *HostFS) DeleteArchive(base, vhostDir, name string, uid int) error {
	return f.deleteIn(TransferDir, validate.TransferFile, base, vhostDir, name, uid)
}

func (f *HostFS) deleteIn(folder string, valid func(string) error, base, vhostDir, name string, uid int) error {
	if err := valid(name); err != nil {
		return err
	}
	dir, err := f.openFolder(folder, base, vhostDir, uid, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !f.owns(st.Uid, uid) {
		return fmt.Errorf("%w: %s is not a regular file owned by uid %d", validate.ErrInvalid, name, uid)
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil {
		return &fs.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}
