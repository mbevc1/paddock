package state

import (
	"context"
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
