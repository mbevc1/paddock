package ops

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/validate"
)

// Base directories the agent may create in or delete from. Every path HostFS touches is a
// relative name below one of these, opened through os.Root so symlinks cannot lead out.
const (
	BaseWWW     = "/srv/www"
	BaseJail    = "/srv/jail"
	BaseFPMRun  = "/run/paddock/fpm"
	BaseArchive = "/var/lib/paddock/agent/archive"
	// BaseMailSpool holds the spool useradd makes for each user, which userdel leaves behind.
	BaseMailSpool = "/var/spool/mail"
	BasePMA       = render.PMABase
	// BaseMariaDBLog holds MariaDB's error log, which the agent only reads.
	BaseMariaDBLog = "/var/log/mariadb"
)

// logBases are folders whose logs openLog may read but HostFS never changes.
var logBases = map[string]bool{BaseMariaDBLog: true}

// DirOwner is openLog's uid that accepts a log owned by its folder's owner or by root.
const DirOwner = -1

var allowedBases = map[string]bool{BaseWWW: true, BaseJail: true, BaseFPMRun: true, BaseArchive: true, BasePMA: true, BaseMailSpool: true, BaseLibView: true}

// HostFS changes directories below the allowed bases. Root prefixes every host path; it is
// "/" on a host and a temp directory in tests.
type HostFS struct {
	Root string
	// Chown sets ownership without following symlinks; nil uses os.Root.Lchown. Tests
	// replace it because they cannot give files away.
	Chown func(r *os.Root, name string, uid, gid int) error
	// ChownFile sets the owner of an open file; nil uses os.File.Chown. Tests replace it for
	// the same reason.
	ChownFile func(f *os.File, uid, gid int) error
	// Owns reports whether a file owned by fileUID belongs to uid in the dumps directory; nil
	// compares them. Tests replace it because their files belong to the test user.
	Owns func(fileUID uint32, uid int) bool
	// MountInfo is the mount table to check before deleting; empty means /proc/self/mountinfo.
	MountInfo string
}

func (f *HostFS) open(base string) (*os.Root, error) {
	if !allowedBases[base] {
		return nil, fmt.Errorf("%w: base %q not allowed", validate.ErrInvalid, base)
	}
	root := f.Root
	if root == "" {
		root = "/"
	}
	return os.OpenRoot(filepath.Join(root, base))
}

func checkRel(rel string) error {
	if rel == "" || filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." ||
		rel == ".." || strings.HasPrefix(rel, "../") || strings.ContainsRune(rel, 0) {
		return fmt.Errorf("%w: relative path %q", validate.ErrInvalid, rel)
	}
	return nil
}

// Mkdir creates base/rel, or fixes an existing directory, with the given mode and owner.
// Parents must exist.
func (f *HostFS) Mkdir(base, rel string, mode fs.FileMode, uid, gid int) error {
	if err := checkRel(rel); err != nil {
		return err
	}
	r, err := f.open(base)
	if err != nil {
		return err
	}
	defer r.Close()
	// os.Root.Mkdir takes permission bits only; Chmod below adds sticky and the like.
	if err := r.Mkdir(rel, mode.Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := r.Lstat(rel)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s/%s is not a directory", validate.ErrInvalid, base, rel)
	}
	chown := f.Chown
	if chown == nil {
		chown = func(r *os.Root, name string, uid, gid int) error { return r.Lchown(name, uid, gid) }
	}
	if err := chown(r, rel, uid, gid); err != nil {
		return err
	}
	// Chmod after chown: chown clears setuid and setgid bits.
	return r.Chmod(rel, mode)
}

// EnsureDir creates base/rel with the given mode and owner, and leaves an existing directory
// as it is: a mount point's owner and mode would change the mounted directory instead.
func (f *HostFS) EnsureDir(base, rel string, mode fs.FileMode, uid, gid int) error {
	if err := checkRel(rel); err != nil {
		return err
	}
	r, err := f.open(base)
	if err != nil {
		return err
	}
	fi, err := r.Lstat(rel)
	_ = r.Close()
	switch {
	case err == nil && fi.IsDir():
		return nil
	case err == nil:
		return fmt.Errorf("%w: %s/%s is not a directory", validate.ErrInvalid, base, rel)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return f.Mkdir(base, rel, mode, uid, gid)
}

// EnsureBase creates an allowed base directory, owned by root, if it is missing.
func (f *HostFS) EnsureBase(base string, mode fs.FileMode) error {
	if !allowedBases[base] {
		return fmt.Errorf("%w: base %q not allowed", validate.ErrInvalid, base)
	}
	root := f.Root
	if root == "" {
		root = "/"
	}
	return os.MkdirAll(filepath.Join(root, base), mode)
}

// Exists reports whether base/rel exists, without following a final symlink.
func (f *HostFS) Exists(base, rel string) (bool, error) {
	if err := checkRel(rel); err != nil {
		return false, err
	}
	r, err := f.open(base)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer r.Close()
	_, err = r.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RemoveTree deletes base/rel and everything below it. It refuses when anything is mounted
// at or below that path: removal would otherwise reach through bind mounts.
func (f *HostFS) RemoveTree(base, rel string) error {
	if err := checkRel(rel); err != nil {
		return err
	}
	target := filepath.Join(base, rel)
	mounted, err := f.mountedBelow(target)
	if err != nil {
		return err
	}
	if mounted != "" {
		return fmt.Errorf("%w: %s is mounted below %s", validate.ErrInvalid, mounted, target)
	}
	r, err := f.open(base)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer r.Close()
	return r.RemoveAll(rel)
}

// mountedBelow returns a mount point at or below hostPath, or "".
func (f *HostFS) mountedBelow(hostPath string) (string, error) {
	mounts, err := f.mountsBelow(hostPath)
	if len(mounts) == 0 {
		return "", err
	}
	return mounts[0], err
}

// mountsBelow returns the mount points at or below hostPath, with Root in front as the mount
// table has it.
func (f *HostFS) mountsBelow(hostPath string) ([]string, error) {
	info := f.MountInfo
	if info == "" {
		info = "/proc/self/mountinfo"
	}
	file, err := os.Open(info) // #nosec G304 -- the mount table path is fixed or set by tests.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	full := filepath.Join(f.Root, hostPath)
	if f.Root == "" {
		full = hostPath
	}
	var out []string
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMount(fields[4])
		if mp == full || strings.HasPrefix(mp, full+"/") {
			out = append(out, mp)
		}
	}
	return out, sc.Err()
}

// ListDirs returns the names of the directories directly in base/rel, not following symlinks;
// a missing base/rel has none.
func (f *HostFS) ListDirs(base, rel string) ([]string, error) {
	if err := checkRel(rel); err != nil {
		return nil, err
	}
	r, err := f.open(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer r.Close()
	d, err := r.Open(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// unescapeMount decodes the octal escapes (\040 for space) the kernel uses in mountinfo.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// PruneOlder removes regular files directly in base that were last modified before cutoff.
func (f *HostFS) PruneOlder(base string, cutoff time.Time) error {
	r, err := f.open(base)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer r.Close()
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := r.Lstat(e.Name())
		if err != nil {
			return err
		}
		if fi.ModTime().Before(cutoff) {
			if err := r.Remove(e.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

// Symlink makes base/rel a symlink to target, replacing a different link. It refuses to
// replace anything that is not a symlink.
func (f *HostFS) Symlink(base, rel, target string) error {
	if err := checkRel(rel); err != nil {
		return err
	}
	r, err := f.open(base)
	if err != nil {
		return err
	}
	defer r.Close()
	if fi, err := r.Lstat(rel); err == nil {
		if fi.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%w: %s/%s exists and is not a symlink", validate.ErrInvalid, base, rel)
		}
		if cur, err := r.Readlink(rel); err == nil && cur == target {
			return nil
		}
		if err := r.Remove(rel); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return r.Symlink(target, rel)
}

// ReplaceSymlink points base/rel at target in one rename, so no reader finds it missing. It
// refuses to replace anything that is not a symlink.
func (f *HostFS) ReplaceSymlink(base, rel, target string) error {
	if err := checkRel(rel); err != nil {
		return err
	}
	r, err := f.open(base)
	if err != nil {
		return err
	}
	defer r.Close()
	if fi, err := r.Lstat(rel); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("%w: %s/%s exists and is not a symlink", validate.ErrInvalid, base, rel)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp := rel + ".paddock-new"
	if err := r.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := r.Symlink(target, tmp); err != nil {
		return err
	}
	if err := r.Rename(tmp, rel); err != nil {
		_ = r.Remove(tmp)
		return err
	}
	return nil
}

// CreateFile writes base/rel with the given mode and owner unless it already exists, and
// reports whether it wrote it.
func (f *HostFS) CreateFile(base, rel string, data []byte, mode fs.FileMode, uid, gid int) (bool, error) {
	if err := checkRel(rel); err != nil {
		return false, err
	}
	r, err := f.open(base)
	if err != nil {
		return false, err
	}
	defer r.Close()
	out, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	chown := f.ChownFile
	if chown == nil {
		chown = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
	}
	_, err = out.Write(data)
	if err == nil {
		err = chown(out, uid, gid)
	}
	if err == nil {
		err = out.Chmod(mode)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = r.Remove(rel)
		return false, err
	}
	return true, nil
}

// LogPos is a place in a log: the file's inode and the byte offset after the last whole line
// read. The zero LogPos stands for a log that did not exist.
type LogPos struct {
	Inode  uint64
	Offset int64
}

// openLog opens base/rel for reading. A missing file gives a nil file and no error. The file
// must be a regular file with one link, owned by uid: the directory it sits in belongs to that
// user, who could otherwise put a symlink or a hard link there in place of the log.
func (f *HostFS) openLog(base, rel string, uid int) (*os.File, int64, uint64, error) {
	if err := checkRel(rel); err != nil {
		return nil, 0, 0, err
	}
	var r *os.Root
	var err error
	if logBases[base] {
		r, err = os.OpenRoot(f.hostPath(base))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, 0, nil
		}
	} else {
		r, err = f.open(base)
	}
	if err != nil {
		return nil, 0, 0, err
	}
	defer r.Close()
	owners := []int{uid}
	if uid == DirOwner {
		di, err := r.Stat(".")
		if err != nil {
			return nil, 0, 0, err
		}
		dst, ok := di.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, 0, 0, fmt.Errorf("%w: %s has no owner", validate.ErrInvalid, base)
		}
		owners = []int{int(dst.Uid), 0}
	}
	// O_NONBLOCK keeps a FIFO in place of the log from stalling the open.
	file, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, 0, nil
	}
	if err != nil {
		return nil, 0, 0, err
	}
	fi, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || !slices.Contains(owners, int(st.Uid)) || st.Nlink != 1 {
		_ = file.Close()
		return nil, 0, 0, fmt.Errorf("%w: %s is not a regular file owned by uid %v with one link", validate.ErrInvalid, rel, owners)
	}
	return file, fi.Size(), st.Ino, nil
}

// Tail returns up to the last limit bytes of base/rel, starting at a whole line, whether the
// file holds more, and the position after its last whole line. A missing file gives nil, the
// zero position and no error. The file must pass openLog's checks.
func (f *HostFS) Tail(base, rel string, uid int, limit int64) ([]byte, bool, LogPos, error) {
	file, size, ino, err := f.openLog(base, rel, uid)
	if file == nil || err != nil {
		return nil, false, LogPos{}, err
	}
	defer file.Close()
	start := max(0, size-limit)
	buf := make([]byte, size-start)
	if _, err := file.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return nil, false, LogPos{}, err
	}
	pos := LogPos{Inode: ino, Offset: start}
	if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
		pos.Offset = start + int64(i) + 1
	}
	if start > 0 {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		} else {
			buf = nil
		}
	}
	return buf, start > 0, pos, nil
}

// LogRead is what ReadAfter found: whole lines and the position after them. Rotated means the
// log was replaced or cut shorter, so it was read from its start; Skipped means more was
// written than one read takes, so the oldest of it was left out.
type LogRead struct {
	Data    []byte
	Next    LogPos
	Rotated bool
	Skipped bool
}

// ReadAfter returns the whole lines written to base/rel after pos, at most limit bytes of the
// newest of them. A line still being written waits for the next read. The file must pass
// openLog's checks.
func (f *HostFS) ReadAfter(base, rel string, uid int, pos LogPos, limit int64) (LogRead, error) {
	file, size, ino, err := f.openLog(base, rel, uid)
	if err != nil {
		return LogRead{}, err
	}
	if file == nil {
		return LogRead{Rotated: pos.Inode != 0}, nil
	}
	defer file.Close()
	var out LogRead
	start := pos.Offset
	if ino != pos.Inode || size < pos.Offset {
		start, out.Rotated = 0, pos.Inode != 0
	}
	if size-start > limit {
		start, out.Skipped = size-limit, true
	}
	buf := make([]byte, size-start)
	if _, err := file.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return LogRead{}, err
	}
	if out.Skipped {
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			out.Next = LogPos{Inode: ino, Offset: size}
			return out, nil
		}
		start, buf = start+int64(i)+1, buf[i+1:]
	}
	out.Next = LogPos{Inode: ino, Offset: start}
	if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
		out.Data = buf[:i+1]
		out.Next.Offset = start + int64(i) + 1
	}
	return out, nil
}
