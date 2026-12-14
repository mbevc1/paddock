package state

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVhostSettings(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "shop.example.com", []string{"www.shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.VhostSettings(ctx, v.N)
	if err != nil {
		t.Fatal(err)
	}
	if got.Access != nil || got.Cron != nil || got.Databases != nil || got.DBUsers != nil || got.Cert.Source != CertACME {
		t.Errorf("a bare vhost = %+v", got)
	}

	if err := s.SetVhostPHPSettings(ctx, v.N, PHPSettings{MemoryLimitMB: 256, UploadMaxMB: 64, MaxExecutionS: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCronJob(ctx, CronJob{VhostN: v.N, Schedule: "every 5m", Script: "public/wp-cron.php", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCronJob(ctx, CronJob{VhostN: v.N, Schedule: "daily at 03:00", Script: "artisan", Args: []string{"backup:run"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccessAccount(ctx, v.N, "shop"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSSHKey(ctx, "shop", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOm1 me@laptop", "SHA256:abc", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDatabase(ctx, v.N, v.ID+"_app"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDBUser(ctx, v.N, v.ID+"_ro", "read"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCert(ctx, v.N, Cert{Source: CertUpload, NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}

	got, err = s.VhostSettings(ctx, v.N)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"n":1,"id":"v00001","primary":"shop.example.com","aliases":["www.shop.example.com"],` +
		`"php_version":"8.3","php":{"memory_limit_mb":256,"upload_max_mb":64,"max_execution_s":60},` +
		`"cron":[{"schedule":"every 5m","script":"public/wp-cron.php","enabled":true},` +
		`{"schedule":"daily at 03:00","script":"artisan","args":["backup:run"],"enabled":false}],` +
		`"access":{"name":"shop","keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOm1 me@laptop"]},` +
		`"databases":["v00001_app"],"db_users":[{"name":"v00001_ro","grants":"read"}],"cert":{"source":"upload"}}`
	if string(b) != want {
		t.Errorf("settings =\n%s\nwant\n%s", b, want)
	}
	if strings.Contains(string(b), "password") {
		t.Error("state.db settings name a password; the agent adds hashes from the host")
	}

	if _, err := s.VhostSettings(ctx, 99); err == nil {
		t.Error("settings of a missing vhost")
	}
}

func TestVhostSettingsRecordTheLibrary(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, _ := s.CreateOwner(ctx, "acme", multiSiteLimits())
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if vs, err := s.VhostSettings(ctx, v.N); err != nil || vs.ReadsLibrary != "" {
		t.Errorf("without the library: %q, %v", vs.ReadsLibrary, err)
	}
	if err := s.SetVhostLibrary(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if vs, err := s.VhostSettings(ctx, v.N); err != nil || vs.ReadsLibrary != "o00001" {
		t.Errorf("with the library: %q, %v", vs.ReadsLibrary, err)
	}
}

func TestVhostSettingsRecordAllowHTTP(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, _ := s.CreateOwner(ctx, "acme", multiSiteLimits())
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if vs, err := s.VhostSettings(ctx, v.N); err != nil || vs.AllowHTTP {
		t.Errorf("a new site: AllowHTTP = %v, %v", vs.AllowHTTP, err)
	}
	if err := s.SetVhostAllowHTTP(ctx, v.N, true); err != nil {
		t.Fatal(err)
	}
	if vs, err := s.VhostSettings(ctx, v.N); err != nil || !vs.AllowHTTP {
		t.Errorf("after allowing HTTP: AllowHTTP = %v, %v", vs.AllowHTTP, err)
	}
}
