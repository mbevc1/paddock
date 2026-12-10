package main

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

var release = api.Build{Version: "0.32.2", Commit: "0ad5c3f9ec58bb2fa1c8ea7fa415d86b5387d6dc",
	Time: time.Date(2026, 12, 10, 17, 19, 7, 0, time.UTC), Go: "go1.27.5", Platform: "linux/amd64"}

func useBuild(t *testing.T, b api.Build) {
	t.Helper()
	saved := currentBuild
	currentBuild = func() api.Build { return b }
	t.Cleanup(func() { currentBuild = saved })
}

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	useBuild(t, release)
	want := "paddock 0.32.2\ncommit  0ad5c3f (2026-12-10 17:19 UTC)\ngo      go1.27.5 linux/amd64\n"
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		if code, out, _ := runCLI(t, args...); code != 0 || out != want {
			t.Errorf("%q: code %d, output %q, want %q", args, code, out, want)
		}
	}

	dirty := release
	dirty.Modified = true
	useBuild(t, dirty)
	if _, out, _ := runCLI(t, "version"); !strings.Contains(out, "commit  0ad5c3f, modified (2026-12-10 17:19 UTC)\n") {
		t.Errorf("a modified build prints %q", out)
	}

	useBuild(t, api.Build{Version: "dev", Go: "go1.27.5", Platform: "linux/amd64"})
	if _, out, _ := runCLI(t, "version"); out != "paddock dev\ngo      go1.27.5 linux/amd64\n" {
		t.Errorf("a build without a VCS stamp prints %q", out)
	}
}

// serveAgent answers agent.version with b on a socket in a temporary directory.
func serveAgent(t *testing.T, b api.Build) string {
	t.Helper()
	store, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	reg := agent.NewRegistry()
	reg.Register(agent.Op{Name: "agent.version", Class: agent.ClassRoot, Handler: func(context.Context, *agent.Call) (any, error) { return b, nil }})
	srv := &agent.Server{Registry: reg, Store: store, PeerUID: func(*net.UnixConn) (uint32, error) { return 0, nil }}
	path := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go srv.ServeConn(ctx, conn)
		}
	}()
	return path
}

func TestVersionOfTheAgent(t *testing.T) {
	useBuild(t, release)
	socket := serveAgent(t, release)
	code, out, errOut := runCLI(t, "version", "-agent", "-socket", socket)
	if code != 0 || !strings.HasSuffix(out, "\nagent   0.32.2, commit 0ad5c3f, go1.27.5\n") || errOut != "" {
		t.Errorf("same build: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	older := release
	older.Version, older.Commit = "0.32.1", "fd70ed7aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	socket = serveAgent(t, older)
	code, out, errOut = runCLI(t, "version", "-agent", "-socket", socket)
	if code != 0 || !strings.HasSuffix(out, "\nagent   0.32.1, commit fd70ed7, go1.27.5\n") ||
		!strings.Contains(errOut, "systemctl restart paddock-agent") {
		t.Errorf("older agent: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	code, out, errOut = runCLI(t, "version", "-agent", "-socket", filepath.Join(t.TempDir(), "missing.sock"))
	if code != 1 || !strings.HasPrefix(out, "paddock 0.32.2\n") || !strings.Contains(errOut, "connect to agent") {
		t.Errorf("no agent: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	if code, _, errOut := runCLI(t, "version", "extra"); code != 1 || !strings.Contains(errOut, "usage: paddock version") {
		t.Errorf("a stray argument: code %d, stderr %q", code, errOut)
	}
}
