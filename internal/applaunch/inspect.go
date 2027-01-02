package applaunch

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"time"

	"github.com/mbevc1/paddock/internal/system"
)

// Inspection is what Inspect found. An empty Problem means the server can start the program.
type Inspection struct {
	Problem string `json:"problem,omitempty"`
	// Missing are the libraries and library versions the program needs and the server lacks.
	Missing []string `json:"missing,omitempty"`
}

// loaders are glibc's program loaders, by Go architecture.
var loaders = map[string]string{"amd64": "/lib64/ld-linux-x86-64.so.2", "arm64": "/lib/ld-linux-aarch64.so.1"}

var machines = map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}

const loaderTimeout = 20 * time.Second

// Inspect checks that the server can start the program name in dir, without running it. It makes
// the program executable, which an SFTP upload often does not.
func Inspect(ctx context.Context, run system.Runner, dir, name string) (Inspection, error) {
	program := filepath.Join(dir, name)
	fi, err := os.Stat(program)
	if errors.Is(err, fs.ErrNotExist) {
		return Inspection{Problem: name + " is not there; upload it over SFTP"}, nil
	}
	if err != nil {
		return Inspection{}, err
	}
	if !fi.Mode().IsRegular() {
		return Inspection{Problem: name + " is not a file"}, nil
	}
	interp, problem, err := readELF(program, name)
	if err != nil || problem != "" {
		return Inspection{Problem: problem}, err
	}
	if fi.Mode().Perm()&0o100 == 0 {
		if err := os.Chmod(program, fi.Mode().Perm()|0o100); err != nil {
			return Inspection{}, err
		}
	}
	if interp == "" {
		return Inspection{}, nil
	}
	missing, err := missingLibraries(ctx, run, interp, program)
	return Inspection{Missing: missing}, err
}

// readELF returns the loader a program asks for, empty for a static one, or why this server
// cannot run it.
func readELF(program, name string) (interp, problem string, err error) {
	f, err := elf.Open(program)
	var format *elf.FormatError
	if errors.As(err, &format) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "", name + " is not a Linux program", nil
	}
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return "", name + " is not a Linux program", nil
	}
	if want := machines[runtime.GOARCH]; f.Machine != want {
		return "", fmt.Sprintf("%s is built for %s, and this server is %s", name, f.Machine, want), nil
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		b := make([]byte, min(p.Filesz, 256))
		if _, err := p.ReadAt(b, 0); err != nil {
			return "", name + " is damaged", nil
		}
		interp = string(bytes.TrimRight(b, "\x00"))
		if interp != loaders[runtime.GOARCH] {
			return "", fmt.Sprintf("%s needs the program loader %q, which this server lacks", name, interp), nil
		}
	}
	return interp, "", nil
}

// missingLibraries has the loader resolve the program's libraries as ldd does, which runs none
// of the program.
func missingLibraries(ctx context.Context, run system.Runner, loader, program string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, loaderTimeout)
	defer cancel()
	res, err := run.Run(ctx, []string{loader, program}, system.Opts{Env: []string{"LD_TRACE_LOADED_OBJECTS=1"}})
	missing := parseMissing(slices.Concat(res.Stdout, []byte("\n"), res.Stderr))
	if err != nil && len(missing) == 0 {
		return nil, fmt.Errorf("resolving the program's libraries: %w", err)
	}
	return missing, nil
}

var (
	missingLibrary = regexp.MustCompile(`(?m)^\s*(\S+) => not found$`)
	missingVersion = regexp.MustCompile("(?m)^.*?([^/\\s]+): version `([^']+)' not found \\(required by ")
)

func parseMissing(out []byte) []string {
	var missing []string
	add := func(s string) {
		if !slices.Contains(missing, s) {
			missing = append(missing, s)
		}
	}
	for _, m := range missingLibrary.FindAllSubmatch(out, -1) {
		add(string(m[1]))
	}
	for _, m := range missingVersion.FindAllSubmatch(out, -1) {
		add(fmt.Sprintf("%s with %s", m[1], m[2]))
	}
	return missing
}
