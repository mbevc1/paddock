package state

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestDBListen(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if got, err := s.DBListen(ctx); err != nil || len(got) != 0 {
		t.Fatalf("a new server's listen addresses = %v, %v", got, err)
	}
	want := []DBListenAddress{
		{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24", "10.9.0.0/16"}},
		{Address: "192.168.1.20", Networks: []string{"192.168.1.0/24"}, Disabled: true},
	}
	if err := s.SetDBListen(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DBListen(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("listen addresses = %v, %v; want %v", got, err, want)
	}
	if err := s.SetDBListen(ctx, want[1:]); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DBListen(ctx); err != nil || !reflect.DeepEqual(got, want[1:]) {
		t.Fatalf("after replacing = %v, %v", got, err)
	}
	if err := s.SetDBListen(ctx, []DBListenAddress{{Address: "10.8.0.5"}}); err == nil {
		t.Error("stored an address without source networks")
	}
}

func TestDBUserRemote(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"v00001_app", "v00001_ro"} {
		if err := s.CreateDBUser(ctx, v.N, name, "all"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.ListRemoteDBUsers(ctx); err != nil || len(got) != 0 {
		t.Fatalf("remote users of a new server = %v, %v", got, err)
	}
	if err := s.SetDBUserRemote(ctx, "v00001_app", true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ListRemoteDBUsers(ctx); err != nil || len(got) != 1 || got[0].Name != "v00001_app" || !got[0].Remote || got[0].VhostN != v.N {
		t.Errorf("remote users = %+v, %v", got, err)
	}
	if u, err := s.GetDBUser(ctx, "v00001_app"); err != nil || !u.Remote {
		t.Errorf("GetDBUser = %+v, %v", u, err)
	}
	if users, _ := s.ListDBUsers(ctx, v.N); len(users) != 2 || !users[0].Remote || users[1].Remote {
		t.Errorf("ListDBUsers = %+v", users)
	}
	if err := s.SetDBUserRemote(ctx, "v00001_gone", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing user = %v", err)
	}
}
