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

func TestLogRotationMigrationCapsTheSize(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if _, err := s.db.ExecContext(ctx, `UPDATE log_rotation SET rotate_mb = 4096`); err != nil {
		t.Fatal(err)
	}
	capSize, err := migrationFiles.ReadFile("migrations/0028_cap_log_rotate_mb.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(capSize)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LogRotation(ctx); err != nil || got.RotateMB != 1024 {
		t.Errorf("after the cap = %+v, %v; want 1024 MB", got, err)
	}
}
