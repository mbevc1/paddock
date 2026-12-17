package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

var (
	migratedOnce sync.Once
	migratedDB   []byte
	migratedErr  error
)

// openTemp opens a copy of a database migrated once per test binary: a full migration takes
// about half a second under the race detector. statetest does the same for other packages.
func openTemp(t *testing.T) *Store {
	t.Helper()
	migratedOnce.Do(func() {
		dir, err := os.MkdirTemp("", "paddock-state-")
		if err != nil {
			migratedErr = err
			return
		}
		defer os.RemoveAll(dir)
		s, err := Open(context.Background(), filepath.Join(dir, "state.db"))
		if err == nil {
			err = s.Close()
		}
		if err == nil {
			migratedDB, err = os.ReadFile(filepath.Join(dir, "state.db"))
		}
		migratedErr = err
	})
	if migratedErr != nil {
		t.Fatalf("migrated state.db: %v", migratedErr)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, migratedDB, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMigrationsApplyAndAreIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	all, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.SchemaVersion(ctx); err != nil || v != len(all) {
		t.Fatalf("SchemaVersion = %d, %v; want %d", v, err, len(all))
	}
	if _, err := s.CreateOwner(ctx, "acme", multiSiteLimits()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()
	if v, err := again.SchemaVersion(ctx); err != nil || v != len(all) {
		t.Errorf("SchemaVersion after reopen = %d, %v", v, err)
	}
	if owners, err := again.ListOwners(ctx); err != nil || len(owners) != 1 {
		t.Errorf("owners after reopen = %v, %v", owners, err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("state.db mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestOwnersAndLimits(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)

	o, err := s.CreateOwner(ctx, "acme", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOwner(ctx, "acme", DefaultLimits()); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate owner: %v", err)
	}
	got, err := s.GetLimits(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxVhosts != 1 || got.DiskMB != 10240 || got.PHPVersions != nil {
		t.Errorf("default limits = %+v", got)
	}

	l := multiSiteLimits()
	l.MaxVhosts, l.PHPVersions = 9, []string{"8.3", "8.4"}
	if err := s.SetLimits(ctx, o.ID, l); err != nil {
		t.Fatal(err)
	}
	if got, err = s.GetLimits(ctx, o.ID); err != nil || got.MaxVhosts != 9 ||
		!slices.Equal(got.PHPVersions, []string{"8.3", "8.4"}) {
		t.Errorf("updated limits = %+v, %v", got, err)
	}
	l.MemoryMaxMB = 0
	if err := s.SetLimits(ctx, o.ID, l); !errors.Is(err, ErrConflict) {
		t.Errorf("zero memory limit: %v", err)
	}
	if err := s.SetLimits(ctx, 999, multiSiteLimits()); !errors.Is(err, ErrNotFound) {
		t.Errorf("limits for missing owner: %v", err)
	}
	if err := s.RenameOwner(ctx, o.ID, "acme-2"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetOwner(ctx, o.ID); err != nil || got.Name != "acme-2" {
		t.Errorf("GetOwner = %+v, %v", got, err)
	}
	if err := s.DeleteOwner(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetLimits(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("limits survive owner deletion: %v", err)
	}
}

func TestVhosts(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil); !errors.Is(err, ErrConflict) {
		t.Errorf("vhost with uninstalled PHP: %v", err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Errorf("adding a PHP version twice: %v", err)
	}

	v1, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", []string{"www.a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if v1.N != 1 || v1.ID != "v00001" || v1.UID != 1000000001 || v1.Status != VhostCreating {
		t.Errorf("first vhost = %+v", v1)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "www.a.example.com", nil); !errors.Is(err, ErrConflict) {
		t.Errorf("domain reuse: %v", err)
	}
	v2, err := s.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil)
	if err != nil || v2.N != 2 {
		t.Fatalf("second vhost = %+v, %v", v2, err)
	}
	if err := s.DeleteVhost(ctx, v2.N); err != nil {
		t.Fatal(err)
	}
	v3, err := s.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil)
	if err != nil || v3.N != 3 {
		t.Errorf("vhost after deletion = %+v, %v; want number 3", v3, err)
	}

	if err := s.SetAliases(ctx, v1.N, []string{"x.example.com", "y.example.com"}); err != nil {
		t.Fatal(err)
	}
	domains, err := s.Domains(ctx, v1.N)
	want := []Domain{{"a.example.com", true}, {"x.example.com", false}, {"y.example.com", false}}
	if err != nil || !slices.Equal(domains, want) {
		t.Errorf("Domains = %v, %v; want %v", domains, err, want)
	}

	if err := s.SetVhostStatus(ctx, v1.N, VhostActive); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostStatus(ctx, v1.N, "bogus"); !errors.Is(err, ErrConflict) {
		t.Errorf("bogus status: %v", err)
	}
	if err := s.SetVhostPHP(ctx, v1.N, "8.4"); !errors.Is(err, ErrConflict) {
		t.Errorf("switch to uninstalled PHP: %v", err)
	}
	got, err := s.GetVhost(ctx, v1.N)
	if err != nil || got.Status != VhostActive || got.PHPVersion != "8.3" {
		t.Errorf("GetVhost = %+v, %v", got, err)
	}
	if _, err := s.GetVhost(ctx, 2); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted vhost: %v", err)
	}
	if n, err := s.CountVhosts(ctx, o.ID); err != nil || n != 2 {
		t.Errorf("CountVhosts = %d, %v", n, err)
	}
	if list, err := s.ListVhosts(ctx, 0); err != nil || len(list) != 2 {
		t.Errorf("ListVhosts = %v, %v", list, err)
	}

	if err := s.RemovePHPVersion(ctx, "8.3"); !errors.Is(err, ErrConflict) {
		t.Errorf("removing PHP in use: %v", err)
	}
	if err := s.DeleteOwner(ctx, o.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("deleting owner with vhosts: %v", err)
	}
}

func TestVhostNumbersExhausted(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE sqlite_sequence SET seq = 65535 WHERE name = 'vhosts'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil); !errors.Is(err, ErrVhostNumbersExhausted) {
		t.Errorf("err = %v, want ErrVhostNumbersExhausted", err)
	}
}

func TestAdmins(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.AddAdmin(ctx, 1, "root-admin", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAdmin(ctx, 1, "other", []byte("x")); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate admin: %v", err)
	}
	if ok, err := s.UseTOTPStep(ctx, 1, 100); err != nil || !ok {
		t.Errorf("first use of step 100: %v, %v", ok, err)
	}
	for _, step := range []int64{100, 99} {
		if ok, err := s.UseTOTPStep(ctx, 1, step); err != nil || ok {
			t.Errorf("reuse of step %d accepted: %v, %v", step, ok, err)
		}
	}
	if ok, _ := s.UseTOTPStep(ctx, 2, 500); ok {
		t.Error("unknown admin accepted a step")
	}
	until := time.Date(2026, 11, 17, 12, 10, 0, 0, time.UTC)
	if err := s.OpenAdminWindow(ctx, 1, until); err != nil {
		t.Fatal(err)
	}
	a, err := s.GetAdmin(ctx, 1)
	if err != nil || !a.WindowUntil.Equal(until) || a.LastUsedStep != 100 || string(a.TOTPSecret) != "secret" {
		t.Errorf("GetAdmin = %+v, %v", a, err)
	}
	if err := s.ResetAdminTOTP(ctx, 1, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if a, err = s.GetAdmin(ctx, 1); err != nil || !a.WindowUntil.IsZero() || a.LastUsedStep != 0 {
		t.Errorf("after reset = %+v, %v", a, err)
	}
	if _, err := s.GetAdmin(ctx, 2); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing admin: %v", err)
	}
}

func TestAuditAndJobs(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	for _, op := range []string{"owner.create", "vhost.create", "vhost.delete"} {
		if _, err := s.AppendAudit(ctx, `{"user_id":1}`, op, `{}`, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := s.ListAudit(ctx, 0, 0, 2)
	if err != nil || len(entries) != 2 || entries[0].Op != "vhost.delete" || entries[1].Op != "vhost.create" {
		t.Fatalf("ListAudit = %+v, %v", entries, err)
	}
	if older, err := s.ListAudit(ctx, entries[1].ID, 0, 10); err != nil || len(older) != 1 || older[0].Op != "owner.create" {
		t.Errorf("older entries = %+v, %v", older, err)
	}
	if page, err := s.ListAudit(ctx, 0, 2, 2); err != nil || len(page) != 1 || page[0].Op != "owner.create" {
		t.Errorf("second page = %+v, %v", page, err)
	}
	if n, err := s.CountAudit(ctx); err != nil || n != 3 {
		t.Errorf("CountAudit = %d, %v", n, err)
	}

	if err := s.CreateJob(ctx, "job-1", "php.version.install", 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateJob(ctx, "job-1", "x", 1, 0); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate job: %v", err)
	}
	if err := s.UpdateJob(ctx, "job-1", JobFailed, "", "apply_failed", "dnf failed"); err != nil {
		t.Fatal(err)
	}
	j, err := s.GetJob(ctx, "job-1")
	if err != nil || j.Status != JobFailed || j.ErrorCode != "apply_failed" || j.ActorUserID != 1 {
		t.Errorf("GetJob = %+v, %v", j, err)
	}
	if _, err := s.GetJob(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing job: %v", err)
	}
}

func TestCerts(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.GetCert(ctx, v.N); err != nil || c.Source != CertACME {
		t.Errorf("default cert = %+v, %v", c, err)
	}
	until := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	if err := s.SetCert(ctx, v.N, Cert{Source: CertUpload, NotAfter: until, Fingerprint: "ab:cd"}); err != nil {
		t.Fatal(err)
	}
	c, err := s.GetCert(ctx, v.N)
	if err != nil || c.Source != CertUpload || !c.NotAfter.Equal(until) || c.Fingerprint != "ab:cd" {
		t.Errorf("GetCert = %+v, %v", c, err)
	}
	if err := s.SetCert(ctx, v.N, Cert{Source: "self"}); !errors.Is(err, ErrConflict) {
		t.Errorf("bad source: %v", err)
	}
	if err := s.DeleteCert(ctx, v.N); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.GetCert(ctx, v.N); c.Source != CertACME {
		t.Errorf("after delete = %+v", c)
	}
}

func TestVhostPHPSettings(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.PHP != DefaultPHPSettings() || v.PHP != (PHPSettings{MemoryLimitMB: 128, UploadMaxMB: 2, MaxExecutionS: 30}) {
		t.Errorf("new vhost settings = %+v", v.PHP)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || got.PHP != DefaultPHPSettings() {
		t.Errorf("the column defaults differ from DefaultPHPSettings: %+v, %v", got.PHP, err)
	}
	want := PHPSettings{MemoryLimitMB: 512, UploadMaxMB: 64, MaxExecutionS: 120}
	if err := s.SetVhostPHPSettings(ctx, v.N, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || got.PHP != want {
		t.Errorf("stored settings = %+v, %v", got.PHP, err)
	}
	if err := s.SetVhostPHPSettings(ctx, 99, want); !errors.Is(err, ErrNotFound) {
		t.Errorf("settings for a missing vhost: %v", err)
	}
}

func TestCreateRefusedOverDiskLimit(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetQuotaState(ctx, o.ID, QuotaState{Warned: true, Enforced: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil); !errors.Is(err, ErrDiskLimit) {
		t.Errorf("vhost over the disk limit: %v", err)
	}
	if err := s.CreateDatabase(ctx, v.N, "v00001_app"); !errors.Is(err, ErrDiskLimit) {
		t.Errorf("database over the disk limit: %v", err)
	}
	if err := s.CreateDBUser(ctx, v.N, "v00001_ro", "read"); !errors.Is(err, ErrDiskLimit) {
		t.Errorf("DB user over the disk limit: %v", err)
	}
	if err := s.CreateAccessAccount(ctx, v.N, "v00001"); err != nil {
		t.Errorf("an access account stores nothing and stays allowed: %v", err)
	}

	if err := s.SetQuotaState(ctx, o.ID, QuotaState{Warned: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDatabase(ctx, v.N, "v00001_app"); err != nil {
		t.Errorf("database after the limit cleared: %v", err)
	}
}

func TestVhostSuspendedBy(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetVhost(ctx, v.N); got.SuspendedBy != "" {
		t.Errorf("new vhost suspended by %q", got.SuspendedBy)
	}
	if err := s.SetVhostSuspension(ctx, v.N, SuspendedByOwner); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetVhost(ctx, v.N); got.Status != VhostSuspended || got.SuspendedBy != SuspendedByOwner {
		t.Errorf("after owner disable = %s by %q", got.Status, got.SuspendedBy)
	}
	if err := s.SetVhostSuspension(ctx, v.N, SuspendedByAdmin); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetVhost(ctx, v.N); got.SuspendedBy != SuspendedByAdmin {
		t.Errorf("admin takeover = %q", got.SuspendedBy)
	}
	if err := s.SetVhostSuspension(ctx, v.N, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetVhost(ctx, v.N); got.Status != VhostActive || got.SuspendedBy != "" {
		t.Errorf("after resume = %s by %q", got.Status, got.SuspendedBy)
	}
	if err := s.SetVhostSuspension(ctx, v.N, "someone"); err == nil {
		t.Error("an unknown suspender was stored")
	}
}

func TestImportVhostKeepsItsNumber(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.ImportVhost(ctx, 7, o.ID, "8.3", "seven.example.com", nil)
	if err != nil || v.N != 7 || v.ID != "v00007" || v.UID != UIDBase+7 || v.Status != VhostCreating {
		t.Fatalf("imported vhost = %+v, %v", v, err)
	}
	if _, err := s.ImportVhost(ctx, 7, o.ID, "8.3", "other.example.com", nil); !errors.Is(err, ErrVhostNumberTaken) {
		t.Errorf("importing a taken number: %v", err)
	}
	if v, err := s.ImportVhost(ctx, 3, o.ID, "8.3", "three.example.com", nil); err != nil || v.ID != "v00003" {
		t.Errorf("a lower free number = %+v, %v", v, err)
	}
	if next, err := s.CreateVhost(ctx, o.ID, "8.3", "next.example.com", nil); err != nil || next.N != 8 {
		t.Errorf("the next new vhost = %+v, %v; want number 8", next, err)
	}
	if _, err := s.ImportVhost(ctx, 0, o.ID, "8.3", "zero.example.com", nil); err == nil {
		t.Error("number 0 was accepted")
	}
}

func TestVhostLibrary(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || got.Library {
		t.Errorf("a new vhost reads the library: %+v, %v", got, err)
	}
	if err := s.SetVhostLibrary(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListVhosts(ctx, o.ID); err != nil || len(list) != 1 || !list[0].Library {
		t.Errorf("vhosts after enabling = %+v, %v", list, err)
	}
	if err := s.SetVhostLibrary(ctx, 999, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing vhost: %v", err)
	}
}

func TestVhostAllowHTTP(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || got.AllowHTTP {
		t.Errorf("a new site answers plain HTTP: %+v, %v", got, err)
	}
	if err := s.SetVhostAllowHTTP(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListVhosts(ctx, o.ID); err != nil || len(list) != 1 || !list[0].AllowHTTP {
		t.Errorf("vhosts after allowing HTTP = %+v, %v", list, err)
	}
	r, err := s.CreateRedirectVhost(ctx, o.ID, Redirect{URL: "https://new.example.com/", Code: 302}, "old.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{r.N, 999} {
		if err := s.SetVhostAllowHTTP(ctx, n, true); !errors.Is(err, ErrNotFound) {
			t.Errorf("SetVhostAllowHTTP(%d) = %v; want ErrNotFound", n, err)
		}
	}
}

func TestRedirectVhosts(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	r := Redirect{URL: "https://new.example.com/", Code: 301, KeepPath: true}
	v, err := s.CreateRedirectVhost(ctx, o.ID, r, "old.example.com", []string{"www.old.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetVhost(ctx, v.N)
	if err != nil || !got.IsRedirect() || *got.Redirect != r || got.PHPVersion != "" || got.Status != VhostCreating {
		t.Errorf("redirect vhost = %+v, %v", got, err)
	}
	if n, err := s.CountVhosts(ctx, o.ID); err != nil || n != 1 {
		t.Errorf("redirects count as vhosts: %d, %v", n, err)
	}
	r2 := Redirect{URL: "https://new.example.com/landing", Code: 302}
	if err := s.SetVhostRedirect(ctx, v.N, r2); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || *got.Redirect != r2 {
		t.Errorf("after SetVhostRedirect = %+v, %v", got.Redirect, err)
	}
	if err := s.SetVhostRedirect(ctx, v.N, Redirect{URL: "https://x.example.com/", Code: 307}); !errors.Is(err, ErrConflict) {
		t.Errorf("code 307: %v", err)
	}
	if err := s.SetVhostLibrary(ctx, v.N, true); err == nil {
		t.Error("a redirect vhost was given the library")
	}

	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	site, err := s.CreateVhost(ctx, o.ID, "8.3", "site.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostRedirect(ctx, site.N, r); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetVhostRedirect on a site: %v", err)
	}
	if err := s.SetVhostPHP(ctx, v.N, "8.3"); err == nil {
		t.Error("a redirect vhost was given PHP")
	}

	if got, _ := s.GetVhost(ctx, v.N); got.Storage || got.HasFiles() {
		t.Errorf("a new redirect has files: %+v", got)
	}
	if err := s.SetVhostStorage(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetVhost(ctx, v.N); err != nil || !got.Storage || !got.HasFiles() || !got.IsRedirect() {
		t.Errorf("after SetVhostStorage = %+v, %v", got, err)
	}
	if err := s.SetVhostStorage(ctx, site.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetVhostStorage on a site: %v", err)
	}
	if got, _ := s.GetVhost(ctx, site.N); got.Storage || !got.HasFiles() {
		t.Errorf("a site = %+v", got)
	}
}

func TestFindAudit(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	for _, e := range []struct{ actor, op, args, result string }{
		{`{"caller_uid":0}`, "owner.create", `{"name":"Acme"}`, "ok"},
		{`{"caller_uid":990,"user_id":2,"role":"admin"}`, "vhost.create", `{"primary_domain":"Shop.example.com"}`, "ok"},
		{`{"caller_uid":990,"user_id":2,"role":"admin"}`, "vhost.create", `{"primary_domain":"blog.example.com"}`, "conflict"},
		{`{"caller_uid":990,"user_id":3,"role":"owner","owner_id":1}`, "db.create", `{"suffix":"app"}`, "job 0123456789abcdef0123456789abcdef: ok"},
		{`{"caller_uid":990,"user_id":3,"role":"owner","owner_id":1}`, "db.create", `{"suffix":"shop"}`, "job 0123456789abcdef0123456789abcdee: apply_failed"},
		{`{"caller_uid":0}`, "owner.create", `{"name":"Čebelarstvo Žužek"}`, "ok"},
		{`{"caller_uid":990,"user_id":2,"role":"admin"}`, "vhost.create", `{"primary_domain":"xn--caf-dma.example"}`, "ok"},
	} {
		if _, err := s.AppendAudit(ctx, e.actor, e.op, e.args, e.result); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		f    AuditFilter
		want []string
	}{
		{"all", AuditFilter{}, []string{`{"primary_domain":"xn--caf-dma.example"}`, `{"name":"Čebelarstvo Žužek"}`, `{"suffix":"shop"}`, `{"suffix":"app"}`, `{"primary_domain":"blog.example.com"}`, `{"primary_domain":"Shop.example.com"}`, `{"name":"Acme"}`}},
		{"text in args, any case", AuditFilter{Text: "SHOP"}, []string{`{"suffix":"shop"}`, `{"primary_domain":"Shop.example.com"}`}},
		{"text in op", AuditFilter{Text: "owner."}, []string{`{"name":"Čebelarstvo Žužek"}`, `{"name":"Acme"}`}},
		{"text in result", AuditFilter{Text: "abcdee"}, []string{`{"suffix":"shop"}`}},
		{"text in any case beyond ASCII", AuditFilter{Text: "čEBELARSTVO žUŽEK"}, []string{`{"name":"Čebelarstvo Žužek"}`}},
		{"text in its ASCII form", AuditFilter{Text: "café", ASCII: "xn--caf-dma"}, []string{`{"primary_domain":"xn--caf-dma.example"}`}},
		{"an ASCII form without text filters nothing", AuditFilter{ASCII: "xn--caf-dma"}, []string{`{"primary_domain":"xn--caf-dma.example"}`, `{"name":"Čebelarstvo Žužek"}`, `{"suffix":"shop"}`, `{"suffix":"app"}`, `{"primary_domain":"blog.example.com"}`, `{"primary_domain":"Shop.example.com"}`, `{"name":"Acme"}`}},
		{"user", AuditFilter{UserID: 2}, []string{`{"primary_domain":"xn--caf-dma.example"}`, `{"primary_domain":"blog.example.com"}`, `{"primary_domain":"Shop.example.com"}`}},
		{"root", AuditFilter{Root: true}, []string{`{"name":"Čebelarstvo Žužek"}`, `{"name":"Acme"}`}},
		{"failed", AuditFilter{Result: AuditFailed}, []string{`{"suffix":"shop"}`, `{"primary_domain":"blog.example.com"}`}},
		{"ok", AuditFilter{Result: AuditOK}, []string{`{"primary_domain":"xn--caf-dma.example"}`, `{"name":"Čebelarstvo Žužek"}`, `{"suffix":"app"}`, `{"primary_domain":"Shop.example.com"}`, `{"name":"Acme"}`}},
		{"combined", AuditFilter{UserID: 3, Result: AuditOK}, []string{`{"suffix":"app"}`}},
		{"a LIKE wildcard is plain text", AuditFilter{Text: "%"}, nil},
	} {
		entries, err := s.FindAudit(ctx, tc.f, 0, 0, 10)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, e := range entries {
			got = append(got, e.Args)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		if n, err := s.CountAuditMatching(ctx, tc.f); err != nil || n != len(tc.want) {
			t.Errorf("%s: CountAuditMatching = %d, %v", tc.name, n, err)
		}
	}
	if page, err := s.FindAudit(ctx, AuditFilter{Text: "example"}, 0, 2, 1); err != nil || len(page) != 1 || page[0].Args != `{"primary_domain":"Shop.example.com"}` {
		t.Errorf("second page of a search = %+v, %v", page, err)
	}
}

// Most owners run one site, so a new owner may create one vhost, one database, one extra DB
// user and one SFTP account until an admin raises the limits.
func TestDefaultLimitsAreForOneSite(t *testing.T) {
	l := DefaultLimits()
	if l.MaxVhosts != 1 || l.MaxDatabases != 1 || l.MaxDBUsers != 1 || l.MaxAccessAccounts != 1 {
		t.Errorf("default limits = %+v, want one vhost, database, extra DB user and SFTP account", l)
	}
	if l.DiskMB != 10240 || l.MaxCronJobs != 5 || l.MemoryMaxMB != 2048 {
		t.Errorf("default limits changed beyond the counts: %+v", l)
	}
}

// multiSiteLimits are DefaultLimits with room for the several vhosts and databases a test makes.
func multiSiteLimits() Limits {
	l := DefaultLimits()
	l.MaxVhosts, l.MaxDatabases, l.MaxDBUsers, l.MaxAccessAccounts = 5, 10, 10, 5
	return l
}

func TestDefaultOwnerLimits(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	got, err := s.DefaultOwnerLimits(ctx)
	if err != nil || !reflect.DeepEqual(got, DefaultLimits()) {
		t.Fatalf("defaults before any change = %+v, %v", got, err)
	}
	want := DefaultLimits()
	want.MaxVhosts, want.DiskMB, want.PHPVersions = 3, 5120, []string{"8.3"}
	if err := s.SetDefaultOwnerLimits(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DefaultOwnerLimits(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("saved defaults = %+v, %v; want %+v", got, err, want)
	}

	// A limit added after the defaults were saved starts at its built-in default, not zero.
	if _, err := s.db.ExecContext(ctx, `UPDATE agent_meta SET value = '{"MaxVhosts":2}' WHERE key = 'default_limits'`); err != nil {
		t.Fatal(err)
	}
	want = DefaultLimits()
	want.MaxVhosts = 2
	if got, err := s.DefaultOwnerLimits(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("partly saved defaults = %+v, %v; want %+v", got, err, want)
	}
}

func TestTempNames(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	if d, err := s.TempDomain(ctx); err != nil || d != "" {
		t.Fatalf("TempDomain = %q, %v; want none", d, err)
	}
	if err := s.SetTempDomain(ctx, "staging.example.net"); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateVhost(ctx, o.ID, "8.3", "b.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostTempName(ctx, a.N, "k3x9.staging.example.net"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostTempName(ctx, b.N, "k3x9.staging.example.net"); !errors.Is(err, ErrConflict) {
		t.Errorf("a second site took the same temporary name: %v", err)
	}
	if v, err := s.GetVhost(ctx, a.N); err != nil || v.TempName != "k3x9.staging.example.net" {
		t.Errorf("GetVhost = %+v, %v", v, err)
	}
	if v, err := s.VhostByDomain(ctx, "k3x9.staging.example.net"); err != nil || v.N != a.N {
		t.Errorf("VhostByDomain(temporary name) = %+v, %v", v, err)
	}
	if err := s.SetTempDomain(ctx, ""); !errors.Is(err, ErrConflict) {
		t.Errorf("the temporary domain was cleared while a site used it: %v", err)
	}

	r, err := s.CreateRedirectVhost(ctx, o.ID, Redirect{URL: "https://example.org/", Code: 301}, "r.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetVhostTempName(ctx, r.N, "r1.staging.example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a redirect took a temporary name: %v", err)
	}

	if err := s.SetVhostTempName(ctx, a.N, ""); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetVhost(ctx, a.N); err != nil || v.TempName != "" {
		t.Errorf("cleared = %+v, %v", v, err)
	}
	if _, err := s.VhostByDomain(ctx, "k3x9.staging.example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a released name still finds a vhost: %v", err)
	}
	if err := s.SetTempDomain(ctx, ""); err != nil {
		t.Errorf("clearing an unused temporary domain: %v", err)
	}
}
