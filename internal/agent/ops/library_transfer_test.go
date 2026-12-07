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

// libraryEnv is an owner with an account and a library, with lib.zip in its transfer folder.
func libraryEnv(t *testing.T) (*env, *agent.Client, *api.Actor, OwnerAccountArgs) {
	t.Helper()
	ctx := context.Background()
	e, o := ownerAccountEnv(t)
	e.host.FS.Owns = func(uint32, int) bool { return true }
	web := e.client(webUID)
	owner := &api.Actor{UserID: 7, Role: api.RoleOwner, OwnerID: o.ID}
	self := OwnerAccountArgs{OwnerID: o.ID}
	if err := e.client(0).Await(ctx, "owner.account.create", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "owner.library.create", owner, self); v.Status != state.JobSucceeded {
		t.Fatalf("library: %+v", v)
	}
	if err := os.WriteFile(filepath.Join(e.root, "srv/www/lib/o00001-transfer/lib.zip"), []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	return e, web, owner, self
}

func TestLibraryArchives(t *testing.T) {
	ctx := context.Background()
	e, web, owner, self := libraryEnv(t)
	var files []DumpFile
	if err := web.Call(ctx, "owner.library.archives.list", owner, "", self, &files); err != nil || len(files) != 1 || files[0].Name != "lib.zip" {
		t.Fatalf("list = %+v, %v", files, err)
	}
	f, err := web.CallFile(ctx, "owner.library.archives.open", owner, "", LibraryFileArgs{OwnerID: self.OwnerID, File: "lib.zip"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	_ = f.Close()
	if string(b) != "PK" {
		t.Errorf("read %q", b)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "owner.library.archives.list", stranger, "", self, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "owner.library.archives.delete", owner, "", LibraryFileArgs{OwnerID: self.OwnerID, File: "../x.zip"}, nil), api.CodeInvalidArgument)
	if err := web.Call(ctx, "owner.library.archives.delete", owner, "", LibraryFileArgs{OwnerID: self.OwnerID, File: "lib.zip"}, nil); err != nil {
		t.Fatal(err)
	}
	if fileExists(e, "srv/www/lib/o00001-transfer/lib.zip") {
		t.Error("the archive is still there")
	}
	wantCode(t, web.Call(ctx, "owner.library.archives.delete", owner, "", LibraryFileArgs{OwnerID: self.OwnerID, File: "lib.zip"}, nil), api.CodeNotFound)
}

func TestLibraryExtractAndExport(t *testing.T) {
	e, web, owner, self := libraryEnv(t)
	e.run.On(systemdRun).Return(system.Result{Stdout: []byte(`{"files":3,"dirs":1,"links":0,"bytes":42}` + "\n")}, nil)

	extract := func(a LibraryExtractArgs) agent.JobView {
		a.OwnerID = self.OwnerID
		return runJob(t, web, "owner.library.extract", owner, a)
	}
	wantJobError(t, extract(LibraryExtractArgs{File: "lib.zip", Replace: true}), api.CodeInvalidArgument)
	wantJobError(t, extract(LibraryExtractArgs{File: "lib.zip", Target: "../v00001"}), api.CodeInvalidArgument)
	wantJobError(t, extract(LibraryExtractArgs{File: "missing.zip"}), api.CodeNotFound)

	mark := len(e.run.Calls())
	if v := extract(LibraryExtractArgs{File: "lib.zip", Target: "vendor", Replace: true, Unwrap: true}); v.Status != state.JobSucceeded {
		t.Fatalf("extract: %+v", v)
	}
	call, ok := helperCall(e, mark)
	if !ok {
		t.Fatal("no helper run")
	}
	got := strings.Join(call.Argv, " ")
	for _, want := range []string{"--uid=o00001 --gid=o00001",
		"--property=BindPaths=/srv/www/lib/o00001 /srv/www/lib/o00001-transfer",
		"--property=TemporaryFileSystem=/srv/www /srv/jail /srv/lib /run/paddock",
		"-- /usr/bin/paddock transfer extract -archive o00001-transfer/lib.zip -target o00001/vendor -max-bytes 10737418240 -replace -unwrap -dir /srv/www/lib -roots o00001",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("helper argv lacks %q:\n%s", want, got)
		}
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/restorecon -RF /srv/www/lib/o00001/vendor") {
		t.Errorf("the extracted folder was not labeled: %q", e.run.Commands()[mark:])
	}

	mark = len(e.run.Calls())
	v := runJob(t, web, "owner.library.export", owner, self)
	if v.Status != state.JobSucceeded || !strings.Contains(string(v.Result), `"file":"library-20261117-120000.tar.gz"`) {
		t.Fatalf("export: %+v", v)
	}
	call, _ = helperCall(e, mark)
	if got := strings.Join(call.Argv, " "); !strings.HasSuffix(got, "transfer export -out o00001-transfer/library-20261117-120000.tar.gz -include o00001 -dir /srv/www/lib -roots o00001 -transfer o00001-transfer") {
		t.Errorf("export argv = %s", got)
	}

	// Without the owner account, nothing runs the helper.
	if err := e.client(0).Await(context.Background(), "owner.account.delete", nil, "", OwnerAccountArgs{Owner: "acme"}, nil); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "owner.library.export", owner, self), api.CodeConflict)
}

func TestReconcileAddsTheLibraryTransferFolder(t *testing.T) {
	e, _, _, _ := libraryEnv(t)
	if err := os.RemoveAll(filepath.Join(e.root, "srv/www/lib/o00001-transfer")); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	if _, err := Reconcile(context.Background(), e.store, e.host); err != nil {
		t.Fatal(err)
	}
	cmds := e.run.Commands()[mark:]
	for _, want := range []string{
		"/usr/sbin/xfs_quota -x -c project -s -p /srv/www/lib/o00001-transfer 100001 /srv/www",
		"/usr/sbin/restorecon -RF /srv/www/lib/o00001-transfer",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("reconcile lacks %q: %q", want, cmds)
		}
	}
	if fi, err := os.Stat(filepath.Join(e.root, "srv/www/lib/o00001-transfer")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("transfer folder: %v, %v", fi, err)
	}

	// Once it exists, reconcile leaves its project alone.
	mark = len(e.run.Calls())
	if _, err := Reconcile(context.Background(), e.store, e.host); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.run.Commands()[mark:] {
		if strings.Contains(c, "o00001-transfer") {
			t.Errorf("a second reconcile touched the transfer folder: %s", c)
		}
	}
}
