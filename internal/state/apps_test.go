package state

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func testApp() App {
	return App{Program: "epp/server", Port: 8000, Args: []string{"-v"}, Env: map[string]string{"KEY": `s3cret "x"`}, Networks: []string{"192.0.2.0/24"}}
}

func appOwner(t *testing.T, s *Store) Owner {
	t.Helper()
	l := DefaultLimits()
	l.MaxVhosts = 5
	o, err := s.CreateOwner(context.Background(), "acme", l)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestAppVhost(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o := appOwner(t, s)
	created, err := s.CreateAppVhost(ctx, o.ID, testApp(), "epp.example.com", []string{"www.epp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetVhost(ctx, created.N)
	if err != nil || !reflect.DeepEqual(got, created) {
		t.Errorf("GetVhost = %+v, %v; want what CreateAppVhost returned, %+v", got, err, created)
	}
	if !got.IsApp() || got.IsSite() || got.IsRedirect() || !got.HasFiles() || got.PHPVersion != "" {
		t.Errorf("kind of %+v", got)
	}

	next := App{Program: "server", Port: 9000, Started: true}
	if err := s.SetVhostApp(ctx, got.N, next); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetVhost(ctx, got.N)
	if err != nil || got.App.Program != "server" || got.App.Port != 9000 || !got.App.Started || len(got.App.Args)+len(got.App.Env)+len(got.App.Networks) != 0 {
		t.Errorf("changed app = %+v, %v", got.App, err)
	}
	for name, err := range map[string]error{
		"allow_http":  s.SetVhostAllowHTTP(ctx, got.N, true),
		"temp_name":   s.SetVhostTempName(ctx, got.N, "abc.tmp.example.com"),
		"direct mail": s.SetVhostDirectMailBlocked(ctx, got.N, true),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.SetVhostMail(ctx, got.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("mail through the gateway on an app: %v", err)
	}
	if err := s.SetVhostStorage(ctx, got.N, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("private space on an app: %v", err)
	}
	if err := s.DeleteVhost(ctx, got.N); err != nil {
		t.Fatal(err)
	}
	if ports, err := s.AppPorts(ctx); err != nil || len(ports) != 0 {
		t.Errorf("ports after the delete = %v, %v", ports, err)
	}
	if _, err := s.CreateAppVhost(ctx, o.ID, next, "epp.example.com", nil); err != nil {
		t.Errorf("reusing a deleted app's port and domain: %v", err)
	}
}

func TestAppPortsAreUnique(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o := appOwner(t, s)
	a, b := testApp(), testApp()
	b.Port = 7000
	first, err := s.CreateAppVhost(ctx, o.ID, a, "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAppVhost(ctx, o.ID, a, "b.example.com", nil); !errors.Is(err, ErrPortTaken) {
		t.Errorf("a second app on port 8000: %v", err)
	}
	if vs, err := s.ListVhosts(ctx, 0); err != nil || len(vs) != 1 {
		t.Errorf("a refused app left %d vhosts, %v", len(vs), err)
	}
	second, err := s.CreateAppVhost(ctx, o.ID, b, "b.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Port = 8000
	if err := s.SetVhostApp(ctx, second.N, b); !errors.Is(err, ErrPortTaken) {
		t.Errorf("moving to a taken port: %v", err)
	}
	if ports, err := s.AppPorts(ctx); err != nil || !slices.Equal(ports, []AppPort{{second.N, 7000}, {first.N, 8000}}) {
		t.Errorf("ports = %v, %v", ports, err)
	}
	if err := s.SetVhostStatus(ctx, first.N, VhostDeleting); err != nil {
		t.Fatal(err)
	}
	if ports, err := s.AppPorts(ctx); err != nil || !slices.Equal(ports, []AppPort{{second.N, 7000}}) {
		t.Errorf("ports while one is deleted = %v, %v", ports, err)
	}
}

func TestAppSecretsStayOutOfErrorsAndSettings(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	o := appOwner(t, s)
	v, err := s.CreateAppVhost(ctx, o.ID, testApp(), "epp.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.VhostSettings(ctx, v.N)
	want := &SettingsApp{Program: "epp/server", Port: 8000, Args: []string{"-v"}, EnvNames: []string{"KEY"}, Networks: []string{"192.0.2.0/24"}}
	if err != nil || !reflect.DeepEqual(set.App, want) {
		t.Errorf("settings = %+v, %v; want %+v", set.App, err, want)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE vhost_apps SET env = '{"KEY": "s3cret'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetVhost(ctx, v.N); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a damaged environment: %v", err)
	}
}
