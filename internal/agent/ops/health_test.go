package ops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

func TestServerHealth(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	until := time.Date(2027, 1, 30, 10, 0, 0, 0, time.UTC)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", State: "certificate(rsa) is valid", NotAfter: until}}, nil
	}
	e.run.OnFunc(func(argv []string) bool {
		return slices.Contains(argv, "is-active") && strings.Contains(argv[len(argv)-1], "-fpm@v00001")
	}).Return(system.Result{ExitCode: 3}, &system.ExitError{Program: "systemctl", ExitCode: 3})

	wantCode(t, web.Call(ctx, "server.health", owner, "", struct{}{}, nil), api.CodeForbidden)

	admin := adminSession(t, e, web)
	var got []VhostHealth
	if err := web.Call(ctx, "server.health", admin, "", struct{}{}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("health = %+v", got)
	}
	h := got[0]
	if h.ID != "v00001" || h.Primary != "shop.example.com" || h.OwnerID != owner.OwnerID ||
		h.Backend != UnitActive || h.FPM != UnitInactive ||
		h.Cert.Source != state.CertACME || h.Cert.NotAfter == nil || !h.Cert.NotAfter.Equal(until) {
		t.Errorf("health = %+v", h)
	}
}

func TestServerHealthWithoutMDStatus(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return nil, errors.New("connection refused") }
	admin := adminSession(t, e, web)
	var got []VhostHealth
	if err := web.Call(ctx, "server.health", admin, "", struct{}{}, &got); err != nil || len(got) != 1 ||
		got[0].Cert.Error != "certificate status unavailable" {
		t.Errorf("health = %+v, %v", got, err)
	}
}

func TestServerHealthSkipsUnitsOfInactiveVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return nil, nil }
	if err := e.store.SetVhostStatus(ctx, 1, state.VhostSuspended); err != nil {
		t.Fatal(err)
	}
	admin := adminSession(t, e, web)
	before := len(e.run.Calls())
	var got []VhostHealth
	if err := web.Call(ctx, "server.health", admin, "", struct{}{}, &got); err != nil || len(got) != 1 ||
		got[0].Backend != "" || got[0].FPM != "" {
		t.Errorf("health = %+v, %v", got, err)
	}
	for _, c := range e.run.Calls()[before:] {
		if slices.Contains(c.Argv, "is-active") {
			t.Errorf("checked a unit of a suspended vhost: %v", c.Argv)
		}
	}
}

func TestDBServerCheck(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	wantCode(t, web.Call(ctx, "db.server.check", owner, "", struct{}{}, nil), api.CodeForbidden)

	admin := adminSession(t, e, web)
	var got DBServerCheck
	if err := web.Call(ctx, "db.server.check", admin, "", struct{}{}, &got); err != nil || !got.UpgradeNeeded {
		t.Errorf("with the check exiting 0, db.server.check = %+v, %v", got, err)
	}
	e.run.On("/usr/bin/mariadb-upgrade").Return(system.Result{ExitCode: 1}, &system.ExitError{Program: "mariadb-upgrade", ExitCode: 1})
	if err := web.Call(ctx, "db.server.check", admin, "", struct{}{}, &got); err != nil || got.UpgradeNeeded {
		t.Errorf("with the check exiting 1, db.server.check = %+v, %v", got, err)
	}
}

func TestCertSummary(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	until := time.Date(2027, 1, 30, 10, 0, 0, 0, time.UTC)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", State: "certificate(rsa) is valid", NotAfter: until, Log: []MDLogEntry{{Type: "renewed"}}}}, nil
	}
	other, err := e.store.CreateOwner(ctx, "other", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: other.ID}

	var got []VhostCert
	if err := web.Call(ctx, "cert.summary", owner, "", VhostListArgs{OwnerID: other.ID}, &got); err != nil || len(got) != 1 {
		t.Fatalf("owner's summary = %+v, %v", got, err)
	}
	if c := got[0]; c.VhostID != "v00001" || c.Cert.Source != state.CertACME || c.Cert.NotAfter == nil || !c.Cert.NotAfter.Equal(until) || c.Cert.Log != nil {
		t.Errorf("summary = %+v", c)
	}
	if err := web.Call(ctx, "cert.summary", stranger, "", VhostListArgs{OwnerID: owner.OwnerID}, &got); err != nil || len(got) != 0 {
		t.Errorf("a stranger's summary = %+v, %v", got, err)
	}
	admin := adminSession(t, e, web)
	for oid, want := range map[int64]int{0: 1, owner.OwnerID: 1, other.ID: 0} {
		if err := web.Call(ctx, "cert.summary", admin, "", VhostListArgs{OwnerID: oid}, &got); err != nil || len(got) != want {
			t.Errorf("an admin's summary of owner %d = %+v, %v", oid, got, err)
		}
	}

	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return nil, errors.New("connection refused") }
	if err := web.Call(ctx, "cert.summary", owner, "", VhostListArgs{}, &got); err != nil || len(got) != 1 || got[0].Cert.Error != "certificate status unavailable" {
		t.Errorf("summary without md-status = %+v, %v", got, err)
	}
}

func TestServerDisks(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	// /srv/www and MariaDB's data directory share one disk; /srv/www itself is missing, so its
	// nearest existing parent counts.
	space := map[string][2]uint64{"/srv": {60 << 30, 200 << 30}, "/var/lib/mysql": {60 << 30, 200 << 30}, "/var/backups/paddock": {10 << 30, 100 << 30}}
	dev := map[string]uint64{"/srv": 1, "/var/lib/mysql": 1, "/var/backups/paddock": 2}
	e.host.DiskSpace = func(p string) (uint64, uint64, error) {
		if s, ok := space[p]; ok {
			return s[0], s[1], nil
		}
		return 0, 0, errors.New("no such file or directory")
	}
	e.host.DiskDevice = func(p string) (uint64, error) {
		if d, ok := dev[p]; ok {
			return d, nil
		}
		return 0, errors.New("no such file or directory")
	}

	wantCode(t, web.Call(ctx, "server.disks", owner, "", struct{}{}, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	var got []DiskView
	if err := web.Call(ctx, "server.disks", admin, "", struct{}{}, &got); err != nil {
		t.Fatal(err)
	}
	want := []DiskView{
		{Holds: []string{DiskDatabases, DiskVhosts}, Avail: 60 << 30, Size: 200 << 30},
		{Holds: []string{DiskBackups}, Avail: 10 << 30, Size: 100 << 30},
	}
	if len(got) != len(want) || !slices.Equal(got[0].Holds, want[0].Holds) || got[0].Avail != want[0].Avail || got[0].Size != want[0].Size ||
		!slices.Equal(got[1].Holds, want[1].Holds) || got[1].Avail != want[1].Avail || got[1].Size != want[1].Size {
		t.Errorf("disks = %+v, want %+v", got, want)
	}

	dev["/var/lib/mysql"] = 3
	if err := web.Call(ctx, "server.disks", admin, "", struct{}{}, &got); err != nil || len(got) != 3 ||
		!slices.Equal(got[0].Holds, []string{DiskDatabases}) || !slices.Equal(got[1].Holds, []string{DiskVhosts}) || !slices.Equal(got[2].Holds, []string{DiskBackups}) {
		t.Errorf("with three disks, disks = %+v, %v; want databases, vhost files, backups", got, err)
	}
	dev["/var/lib/mysql"] = 1

	delete(space, "/var/backups/paddock")
	delete(dev, "/var/backups/paddock")
	if err := web.Call(ctx, "server.disks", admin, "", struct{}{}, &got); err != nil || len(got) != 1 || len(got[0].Holds) != 2 {
		t.Errorf("with the backup location unreadable, disks = %+v, %v", got, err)
	}
}

func TestServerLoad(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	files := map[string]string{
		"loadavg": "0.42 1.35 2.30 2/345 6789\n",
		"meminfo": "MemTotal:        4000000 kB\nMemFree:          100000 kB\nMemAvailable:    1000000 kB\nBuffers:            2048 kB\n",
	}
	e.host.Proc = func(name string) ([]byte, error) {
		if f, ok := files[name]; ok {
			return []byte(f), nil
		}
		return nil, errors.New("no such file or directory")
	}
	e.host.NumCPU = func() int { return 4 }

	wantCode(t, web.Call(ctx, "server.load", owner, "", struct{}{}, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	var got LoadView
	if err := web.Call(ctx, "server.load", admin, "", struct{}{}, &got); err != nil {
		t.Fatal(err)
	}
	want := LoadView{Load: [3]float64{0.42, 1.35, 2.30}, CPUs: 4, MemTotal: 4000000 << 10, MemAvailable: 1000000 << 10}
	if got != want {
		t.Errorf("load = %+v, want %+v", got, want)
	}

	for name, bad := range map[string]string{"loadavg": "0.42 x 2.30 2/345 6789\n", "meminfo": "MemTotal:        4000000 kB\n"} {
		good := files[name]
		files[name] = bad
		if err := web.Call(ctx, "server.load", admin, "", struct{}{}, &got); err == nil {
			t.Errorf("an unreadable %s gives %+v, no error", name, got)
		}
		files[name] = good
	}
}

func TestAgentVersion(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	e.host.Version = "0.32.2"
	var got api.Build
	if err := e.client(0).Call(ctx, "agent.version", nil, "", struct{}{}, &got); err != nil {
		t.Fatal(err)
	}
	if want := api.CurrentBuild("0.32.2"); got != want {
		t.Errorf("agent.version = %+v, want %+v", got, want)
	}
	wantCode(t, web.Call(ctx, "agent.version", owner, "", struct{}{}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "agent.version", nil, "", struct{}{}, nil), api.CodeForbidden)
}
