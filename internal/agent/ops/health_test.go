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
	other, err := e.store.CreateOwner(ctx, "other", state.DefaultLimits())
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
