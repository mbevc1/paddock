package ops

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

// transferVhost is an active vhost whose files count as the vhost's, with site.zip in its
// transfer directory.
func transferVhost(t *testing.T) (*env, *agent.Client, *api.Actor) {
	t.Helper()
	e, web, owner, _ := activeVhost(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	dir := filepath.Join(e.root, "srv/www/v00001", TransferDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "site.zip"), []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	return e, web, owner
}

func helperCall(e *env, mark int) (system.Call, bool) {
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == systemdRun {
			return c, true
		}
	}
	return system.Call{}, false
}

func TestFilesExtract(t *testing.T) {
	e, web, owner := transferVhost(t)
	e.run.On(systemdRun).Return(system.Result{Stdout: []byte(`{"files":3,"dirs":1,"links":0,"bytes":42,"unwrapped":"wordpress"}` + "\n")}, nil)
	mark := len(e.run.Calls())
	v := runJob(t, web, "files.extract", owner, TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "public/shop", Replace: true, Unwrap: true})
	if v.Status != state.JobSucceeded || !strings.Contains(string(v.Result), `"files":3`) || !strings.Contains(string(v.Result), `"target":"public/shop"`) ||
		!strings.Contains(string(v.Result), `"unwrapped":"wordpress"`) {
		t.Fatalf("job = %+v", v)
	}
	c, ok := helperCall(e, mark)
	if !ok {
		t.Fatal("the helper did not run")
	}
	argv := strings.Join(c.Argv, " ")
	for _, want := range []string{"--wait --pipe", "--uid=v00001 --gid=v00001", "--property=Slice=paddock-owner-1.slice",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
		"-- /usr/bin/paddock transfer extract -dir /srv/www/v00001 -archive transfer/site.zip -target public/shop -max-bytes 10737418240 -replace -unwrap"} {
		if !strings.Contains(argv, want) {
			t.Errorf("helper argv lacks %q:\n%s", want, argv)
		}
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/restorecon -RF /srv/www/v00001/public/shop") {
		t.Errorf("the target was not relabelled: %q", e.run.Commands()[mark:])
	}
}

// The vhost's own folder belongs to root, so replacing public or private as a whole cannot
// stage the new copy beside it: the helper swaps the folder's contents in place instead.
func TestFilesExtractReplacesATopFolderInPlace(t *testing.T) {
	e, web, owner := transferVhost(t)
	e.run.On(systemdRun).Return(system.Result{Stdout: []byte(`{"files":1,"dirs":0,"links":0,"bytes":1}` + "\n")}, nil)
	for target, want := range map[string]string{
		"public":      "-target public -max-bytes 10737418240 -replace -in-place",
		"private":     "-target private -max-bytes 10737418240 -replace -in-place",
		"public/shop": "-target public/shop -max-bytes 10737418240 -replace",
	} {
		mark := len(e.run.Calls())
		if v := runJob(t, web, "files.extract", owner, TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: target, Replace: true}); v.Status != state.JobSucceeded {
			t.Fatalf("%s: %+v", target, v)
		}
		c, ok := helperCall(e, mark)
		if !ok {
			t.Fatalf("%s: the helper did not run", target)
		}
		argv := strings.Join(c.Argv, " ")
		if !strings.HasSuffix(argv, want) {
			t.Errorf("%s: helper argv ends %q, want %q", target, argv[max(0, len(argv)-len(want)-20):], want)
		}
	}
}

func TestHelperPipesPassSELinux(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "selinux", "paddock.cil"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "(allow system_dbusd_t unconfined_service_t (fifo_file (write)))") {
		t.Error("paddock.cil does not let dbus-broker take the agent's pipes, so systemd-run --pipe fails")
	}
}

func TestFilesExtractRefusals(t *testing.T) {
	ctx := context.Background()
	e, web, owner := transferVhost(t)
	for name, tc := range map[string]struct {
		args TransferExtractArgs
		code api.Code
	}{
		"logs":            {TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "logs"}, api.CodeInvalidArgument},
		"parent target":   {TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "public/../x"}, api.CodeInvalidArgument},
		"path as file":    {TransferExtractArgs{VhostID: "v00001", File: "../dumps/x.zip", Target: "public"}, api.CodeInvalidArgument},
		"missing archive": {TransferExtractArgs{VhostID: "v00001", File: "gone.zip", Target: "public"}, api.CodeNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			mark := len(e.run.Calls())
			wantJobError(t, runJob(t, web, "files.extract", owner, tc.args), tc.code)
			if _, ran := helperCall(e, mark); ran {
				t.Error("the helper ran")
			}
		})
	}

	e.host.mu.Lock()
	e.host.dumping = map[string]bool{"v00001": true}
	e.host.mu.Unlock()
	wantJobError(t, runJob(t, web, "files.extract", owner, TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "public"}), api.CodeConflict)
	e.host.mu.Lock()
	e.host.dumping = nil
	e.host.mu.Unlock()

	if err := e.store.SetQuotaState(ctx, owner.OwnerID, state.QuotaState{Enforced: true}); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "files.export", owner, TransferExportArgs{VhostID: "v00001", Scope: ScopeSite}), api.CodeLimitExceeded)
}

func TestFilesExtractShowsTheHelpersError(t *testing.T) {
	e, web, owner := transferVhost(t)
	e.run.On(systemdRun).Fail("paddock transfer: unsafe archive: entry \"../x.php\" has an invalid path\n")
	v := runJob(t, web, "files.extract", owner, TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "public"})
	wantJobError(t, v, api.CodeInvalidArgument)
	if v.Error != nil && !strings.Contains(v.Error.Message, `entry "../x.php" has an invalid path`) {
		t.Errorf("message = %q", v.Error.Message)
	}
}

// The helper words its file errors itself; the agent passes them on without its prefix.
func TestFilesExtractShowsAFileErrorPlainly(t *testing.T) {
	e, web, owner := transferVhost(t)
	e.run.On(systemdRun).Fail("paddock transfer: could not create folder public/shop.paddock-new: the site's disk quota is used up\n")
	v := runJob(t, web, "files.extract", owner, TransferExtractArgs{VhostID: "v00001", File: "site.zip", Target: "public/shop", Replace: true})
	if want := "extracting site.zip failed: could not create folder public/shop.paddock-new: the site's disk quota is used up"; v.Error == nil || v.Error.Message != want {
		t.Errorf("error = %+v, want %q", v.Error, want)
	}
}

func TestFilesExport(t *testing.T) {
	e, web, owner := transferVhost(t)
	e.run.On(systemdRun).Return(system.Result{Stdout: []byte(`{"files":10,"dirs":2,"links":0,"bytes":4096}`)}, nil)
	mark := len(e.run.Calls())
	v := runJob(t, web, "files.export", owner, TransferExportArgs{VhostID: "v00001", Scope: ScopeSite})
	if v.Status != state.JobSucceeded || !strings.Contains(string(v.Result), `"file":"site-20261117-120000.tar.gz"`) {
		t.Fatalf("job = %+v", v)
	}
	c, _ := helperCall(e, mark)
	if argv := strings.Join(c.Argv, " "); !strings.Contains(argv, "transfer export -dir /srv/www/v00001 -out transfer/site-20261117-120000.tar.gz -include public,private") {
		t.Errorf("helper argv: %s", argv)
	}
	wantJobError(t, runJob(t, web, "files.export", owner, TransferExportArgs{VhostID: "v00001", Scope: "logs"}), api.CodeInvalidArgument)
}

func TestFilesArchives(t *testing.T) {
	ctx := context.Background()
	e, web, owner := transferVhost(t)
	var files []DumpFile
	if err := web.Call(ctx, "files.archives.list", owner, "", VhostIDArgs{VhostID: "v00001"}, &files); err != nil || len(files) != 1 || files[0].Name != "site.zip" {
		t.Fatalf("list = %+v, %v", files, err)
	}
	f, err := web.CallFile(ctx, "files.archives.open", owner, "", DumpArgs{VhostID: "v00001", File: "site.zip"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	_ = f.Close()
	if string(b) != "PK" {
		t.Errorf("read %q", b)
	}
	if err := web.Call(ctx, "files.archives.delete", owner, "", DumpArgs{VhostID: "v00001", File: "site.zip"}, nil); err != nil {
		t.Fatal(err)
	}
	if fileExists(e, "srv/www/v00001/transfer/site.zip") {
		t.Error("the archive is still there")
	}
	wantCode(t, web.Call(ctx, "files.archives.delete", owner, "", DumpArgs{VhostID: "v00001", File: "site.zip"}, nil), api.CodeNotFound)
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	wantCode(t, web.Call(ctx, "files.archives.list", other, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}
