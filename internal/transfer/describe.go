package transfer

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// Describe rewrites the file errors in err into words an owner can act on. os.Root names the
// system calls it makes, so "mkdirat public.paddock-new: permission denied" becomes "could
// not create folder public.paddock-new: permission denied". The result still unwraps to err.
func Describe(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var le *os.LinkError
	if errors.As(err, &le) {
		msg = strings.Replace(msg, le.Error(), "could not "+action(le.Op)+" "+le.Old+" to "+le.New+": "+reason(le.Err), 1)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		msg = strings.Replace(msg, pe.Error(), "could not "+action(pe.Op)+" "+pe.Path+": "+reason(pe.Err), 1)
	}
	if msg == err.Error() {
		return err
	}
	return described{msg: msg, err: err}
}

type described struct {
	msg string
	err error
}

func (d described) Error() string { return d.msg }
func (d described) Unwrap() error { return d.err }

// action names what a failed file operation was doing.
func action(op string) string {
	switch op {
	case "mkdir", "mkdirat", "mkdirall":
		return "create folder"
	case "open", "openat":
		return "open"
	case "unlink", "unlinkat", "remove", "removeall", "rmdir":
		return "remove"
	case "rename", "renameat":
		return "move"
	case "stat", "lstat", "statat", "fstatat":
		return "read the details of"
	case "chmod", "fchmodat":
		return "change the permissions of"
	case "chown", "lchown", "fchownat":
		return "change the owner of"
	case "symlink", "symlinkat":
		return "create the link"
	case "readlink", "readlinkat":
		return "read the link"
	case "chtimes", "utimensat":
		return "set the times of"
	}
	return op
}

// reason words the causes an owner can do something about; others keep the system's text.
func reason(err error) string {
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return "the disk is full"
	case errors.Is(err, syscall.EDQUOT):
		return "the site's disk quota is used up"
	case errors.Is(err, syscall.ENOENT):
		return "it does not exist"
	case errors.Is(err, syscall.EEXIST):
		return "it already exists"
	case errors.Is(err, syscall.ENOTDIR):
		return "part of the path is not a folder"
	case errors.Is(err, syscall.EISDIR):
		return "it is a folder"
	case errors.Is(err, syscall.ENOTEMPTY):
		return "the folder is not empty"
	case errors.Is(err, syscall.EROFS):
		return "the file system is read-only"
	}
	return err.Error()
}
