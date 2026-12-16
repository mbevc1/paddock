package state

import (
	"context"
	"testing"
)

func TestLogRotationDefaultsAndChanges(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	got, err := s.LogRotation(ctx)
	if err != nil || got != (LogRotation{KeepDays: 30, RotateMB: 100}) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	want := LogRotation{KeepDays: 7, RotateMB: 50}
	if err := s.SetLogRotation(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LogRotation(ctx); err != nil || got != want {
		t.Errorf("after set = %+v, %v; want %+v", got, err, want)
	}
}
