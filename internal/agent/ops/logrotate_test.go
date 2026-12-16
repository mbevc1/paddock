package ops

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

func TestRotateSiteLogsReopensTheLogs(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	logs := filepath.Join(e.root, BaseWWW, "v00001", LogsDir)
	for _, name := range []string{"access.log", "error.log", "php-error.log", "php-fpm.log"} {
		if err := os.WriteFile(filepath.Join(logs, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(e.run.Calls())
	if err := RotateSiteLogs(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	day := e.now.Format("20060102")
	for _, name := range []string{"access.log", "error.log", "php-error.log", "php-fpm.log"} {
		if !fileExists(e, filepath.Join(BaseWWW, "v00001", LogsDir, name+"-"+day)) {
			t.Errorf("%s was not rotated", name)
		}
	}
	got := e.run.Commands()[mark:]
	for _, want := range []string{
		"/usr/bin/systemctl reload paddock-httpd@v00001.service",
		"/usr/bin/systemctl kill --kill-who=main --signal=SIGUSR1 paddock-php83-fpm@v00001.service",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("commands %q lack %q", got, want)
		}
	}

	mark = len(e.run.Calls())
	if err := RotateSiteLogs(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.run.Commands()[mark:] {
		if strings.Contains(c, "reload") || strings.Contains(c, " kill ") {
			t.Errorf("nothing was rotated, but %q ran", c)
		}
	}
}

func TestRotateSiteLogsLeavesStoppedUnitsAlone(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	e.run.On("/usr/bin/systemctl", "is-active").Return(system.Result{ExitCode: 3}, &system.ExitError{Program: "systemctl", ExitCode: 3})
	if err := os.WriteFile(filepath.Join(e.root, BaseWWW, "v00001", LogsDir, "access.log"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetVhostStatus(ctx, 1, state.VhostSuspended); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	if err := RotateSiteLogs(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if !fileExists(e, filepath.Join(BaseWWW, "v00001", LogsDir, "access.log-"+e.now.Format("20060102"))) {
		t.Error("a suspended vhost's log was not rotated")
	}
	for _, c := range e.run.Commands()[mark:] {
		if strings.Contains(c, "reload") || strings.Contains(c, " kill ") {
			t.Errorf("a stopped unit was signaled: %q", c)
		}
	}
}
