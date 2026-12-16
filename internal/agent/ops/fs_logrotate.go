package ops

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/validate"
)

// LogsDir is the folder of a vhost's logs.
const LogsDir = "logs"

// rotatedSuffix matches what follows "<log>-" in a rotated copy's name: its day, the time when
// it was rotated a second time that day, then ".gz" once compressed and ".gz.tmp" while that runs.
var rotatedSuffix = regexp.MustCompile(`^[0-9]{8}(-[0-9]{6})?(\.gz(\.tmp)?)?$`)

// RotateLogs renames each of names in the vhost's logs folder that is due: one not rotated yet
// on now's day and not empty, or one of maxBytes or more. A copy is named "<log>-YYYYMMDD", or
// "<log>-YYYYMMDD-HHMMSS" when the day already has one. It returns the logs it rotated; the
// writers must reopen them. A log that is not a regular file of uid with one link is refused.
func (f *HostFS) RotateLogs(base, vhostDir string, uid int, now time.Time, names []string, maxBytes int64) ([]string, error) {
	dir, entries, err := f.openLogs(base, vhostDir, uid)
	if dir == nil {
		return nil, err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	day := now.Format("20060102")
	var rotated []string
	var errs []error
	for _, name := range names {
		st, ok, err := f.statLog(fd, name, uid)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok || st.Size == 0 {
			continue
		}
		today := slices.ContainsFunc(entries, func(e string) bool { return strings.HasPrefix(e, name+"-"+day) })
		if today && st.Size < maxBytes {
			continue
		}
		target := name + "-" + day
		if today {
			target = name + "-" + now.Format("20060102-150405")
		}
		if exists(fd, target) || exists(fd, target+".gz") {
			errs = append(errs, fmt.Errorf("%w: %s/%s/%s exists", validate.ErrInvalid, vhostDir, LogsDir, target))
			continue
		}
		if err := unix.Renameat(fd, name, fd, target); err != nil {
			errs = append(errs, fmt.Errorf("rotating %s/%s/%s: %w", vhostDir, LogsDir, name, err))
			continue
		}
		entries = append(entries, target)
		rotated = append(rotated, name)
	}
	return rotated, errors.Join(errs...)
}

// TidyLogs compresses each rotated copy of names that nothing has written to for settle, and
// deletes rotated copies last written more than keep ago. Other files are left alone.
func (f *HostFS) TidyLogs(base, vhostDir string, uid int, now time.Time, names []string, settle, keep time.Duration) error {
	dir, entries, err := f.openLogs(base, vhostDir, uid)
	if dir == nil {
		return err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	var errs []error
	for _, e := range entries {
		if !slices.ContainsFunc(names, func(n string) bool {
			return strings.HasPrefix(e, n+"-") && rotatedSuffix.MatchString(e[len(n)+1:])
		}) {
			continue
		}
		// A temporary copy is left only by a compression that did not finish.
		if strings.HasSuffix(e, ".gz.tmp") {
			if err := unix.Unlinkat(fd, e, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
			continue
		}
		st, ok, err := f.statLog(fd, e, uid)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		age := now.Sub(time.Unix(st.Mtim.Unix()))
		switch {
		case age > keep:
			if err := unix.Unlinkat(fd, e, 0); err != nil {
				errs = append(errs, fmt.Errorf("deleting %s/%s/%s: %w", vhostDir, LogsDir, e, err))
			}
		case !strings.HasSuffix(e, ".gz") && age >= settle:
			if err := f.compressLog(fd, e, st, uid); err != nil {
				errs = append(errs, fmt.Errorf("compressing %s/%s/%s: %w", vhostDir, LogsDir, e, err))
			}
		}
	}
	return errors.Join(errs...)
}

// openLogs opens the vhost's logs folder and lists it. A missing folder gives a nil folder and
// no error.
func (f *HostFS) openLogs(base, vhostDir string, uid int) (*os.File, []string, error) {
	dir, err := f.openFolder(LogsDir, base, vhostDir, uid, false)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	entries, err := dir.Readdirnames(-1)
	if err != nil {
		_ = dir.Close()
		return nil, nil, err
	}
	slices.Sort(entries)
	return dir, entries, nil
}

// statLog stats name in the folder without following a symlink. It reports false for a missing
// file, and an error unless the file is a regular file of uid with one link.
func (f *HostFS) statLog(dirFD int, name string, uid int) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !f.owns(st.Uid, uid) || st.Nlink != 1 {
		return st, false, fmt.Errorf("%w: %s is not a regular file owned by uid %d with one link", validate.ErrInvalid, name, uid)
	}
	return st, true, nil
}

// compressLog writes name as name.gz, owned by uid with name's modification time, then deletes
// name. The copy is written under a temporary name, so a failed run leaves name as it was.
func (f *HostFS) compressLog(dirFD int, name string, st unix.Stat_t, uid int) error {
	if exists(dirFD, name+".gz") {
		return fmt.Errorf("%w: %s.gz exists", validate.ErrInvalid, name)
	}
	inFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(inFD), name)
	defer in.Close()
	var opened unix.Stat_t
	if err := unix.Fstat(inFD, &opened); err != nil {
		return err
	}
	if opened.Ino != st.Ino || opened.Dev != st.Dev {
		return fmt.Errorf("%w: %s changed while it was opened", validate.ErrInvalid, name)
	}
	tmp := name + ".gz.tmp"
	outFD, err := unix.Openat(dirFD, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(outFD), tmp)
	err = f.chownFile(out, uid, uid)
	if err == nil {
		err = out.Chmod(0o600)
	}
	if err == nil {
		zw := gzip.NewWriter(out)
		if _, err = io.Copy(zw, in); err == nil {
			err = zw.Close()
		}
	}
	if err == nil {
		err = unix.Futimes(outFD, []unix.Timeval{unix.NsecToTimeval(st.Atim.Nano()), unix.NsecToTimeval(st.Mtim.Nano())})
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = unix.Renameat(dirFD, tmp, dirFD, name+".gz")
	}
	if err != nil {
		_ = unix.Unlinkat(dirFD, tmp, 0)
		return err
	}
	return unix.Unlinkat(dirFD, name, 0)
}

func exists(dirFD int, name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}
