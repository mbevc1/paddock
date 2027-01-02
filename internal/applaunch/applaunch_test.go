package applaunch

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/system"
)

// The test binary plays both the launcher and the program it starts, in processes of their own,
// since the confinement cannot be undone.
func TestMain(m *testing.M) {
	switch os.Getenv("APPLAUNCH_TEST") {
	case "launch":
		port, _ := strconv.Atoi(os.Args[1])
		err := Run(port, []string{os.Args[0], os.Args[1], os.Args[2], "last arg"}, []string{"APPLAUNCH_TEST=program", "GREETING=hello there"})
		fmt.Println("launch failed:", err)
		os.Exit(1)
	case "program":
		program()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// program reports what a confined program can do.
func program() {
	say := func(what string, err error) { fmt.Printf("%s: %v\n", what, err) }
	fmt.Println("args:", strings.Join(os.Args[3:], ","), "greeting:", os.Getenv("GREETING"))
	own, _ := strconv.Atoi(os.Args[1])
	other, _ := strconv.Atoi(os.Args[2])
	say("own", bindTCP(0, own))
	say("own again as IPPROTO_TCP", bindTCP(unix.IPPROTO_TCP, own))
	say("other", bindTCP(0, other))
	say("other over MPTCP", bindTCP(unix.IPPROTO_MPTCP, other))
	say("other over SMC", bindTCP(256, other))
	_, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
	say("io_uring", errno)
	// From another thread, since a program is free to start them.
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		done <- bindTCP(0, other)
	}()
	say("other from a thread", <-done)
	l, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(own))
	say("net.Listen on own", err)
	if err == nil {
		go func() {
			if c, err := l.Accept(); err == nil {
				_ = c.Close()
			}
		}()
		c, err := new(net.Dialer).DialContext(context.Background(), "tcp", l.Addr().String())
		say("dial out", err)
		if err == nil {
			_ = c.Close()
		}
	}
}

func bindTCP(proto, port int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, proto)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestRunConfinesTheProgramToItsPort(t *testing.T) {
	if landlockABI() < landlockNetABI {
		t.Skip("this kernel has no Landlock network rules")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res, err := system.Exec{}.Run(t.Context(), []string{self, strconv.Itoa(freePort(t)), strconv.Itoa(freePort(t))},
		system.Opts{Env: []string{"APPLAUNCH_TEST=launch"}})
	out := string(res.Stdout) + string(res.Stderr)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := `args: last arg greeting: hello there
own: <nil>
own again as IPPROTO_TCP: <nil>
other: permission denied
other over MPTCP: protocol not supported
other over SMC: protocol not supported
io_uring: function not implemented
other from a thread: permission denied
net.Listen on own: <nil>
dial out: <nil>
`
	if out != want {
		t.Errorf("the program reports:\n%s\nwant:\n%s", out, want)
	}
}

func TestRunReportsAProgramItCannotStart(t *testing.T) {
	if landlockABI() < landlockNetABI {
		t.Skip("this kernel has no Landlock network rules")
	}
	if err := Run(8000, nil, nil); err == nil {
		t.Error("an empty command line started")
	}
}

// dynamicProgram returns a copy of a program that needs libc.
func dynamicProgram(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("/bin/true")
	if err != nil || !bytes.Contains(b, []byte("libc.so.6\x00")) {
		t.Skip("no dynamic /bin/true to copy here")
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInspect(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	b := dynamicProgram(t, dir, "good")
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("nolib", bytes.Replace(b, []byte("libc.so.6\x00"), []byte("libq.so.6\x00"), 1))
	write("script", []byte("#!/bin/sh\necho hi\n"))
	write("empty", nil)
	write("cut", b[:100])
	other := bytes.Clone(b)
	other[18], other[19] = 8, 0 // e_machine: MIPS
	write("mips", other)
	write("musl", bytes.Replace(b, []byte("/ld-linux"), []byte("/ld-other"), 1))
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		problem string
		missing []string
	}{
		"good":   {},
		"nolib":  {missing: []string{"libq.so.6"}},
		"absent": {problem: "absent is not there; upload it over SFTP"},
		"script": {problem: "script is not a Linux program"},
		"empty":  {problem: "empty is not a Linux program"},
		"cut":    {problem: "cut is not a Linux program"},
		"mips":   {problem: "mips is built for EM_MIPS"},
		"musl":   {problem: "musl needs the program loader"},
		"folder": {problem: "folder is not a file"},
	} {
		got, err := Inspect(ctx, system.Exec{}, dir, name)
		if err != nil || (want.problem == "") != (got.Problem == "") || !strings.HasPrefix(got.Problem, want.problem) ||
			!slices.Equal(got.Missing, want.missing) {
			t.Errorf("Inspect(%s) = %+v, %v; want %+v", name, got, err, want)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "good")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("an uploaded program is %v, %v; want it executable", fi.Mode(), err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "script")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("a refused file is now %v, %v", fi.Mode(), err)
	}
}

// What ldd printed for a program built on a newer system.
func TestParseMissing(t *testing.T) {
	out := "epp/app: /lib64/libstdc++.so.6: version `CXXABI_1.3.11' not found (required by epp/app)\n" +
		"epp/app: /lib64/libstdc++.so.6: version `CXXABI_1.3.11' not found (required by epp/lib.so)\n" +
		"\tlinux-vdso.so.1 =>  (0x00007ffd)\n\tlibatomic.so.1 => not found\n\tlibc.so.6 => /lib64/libc.so.6 (0x00007f)\n"
	want := []string{"libatomic.so.1", "libstdc++.so.6 with CXXABI_1.3.11"}
	if got := parseMissing([]byte(out)); !slices.Equal(got, want) {
		t.Errorf("parseMissing = %q, want %q", got, want)
	}
}
