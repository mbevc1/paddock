package state

import (
	"context"
	"errors"
	"testing"
)

func TestSQLSrvSetting(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if got, err := s.GetSQLSrv(ctx); err != nil || got.Enabled || got.AcceptedBy != 0 || !got.AcceptedAt.IsZero() {
		t.Fatalf("a new server's SQL Server support = %+v, %v", got, err)
	}
	if err := s.EnableSQLSrv(ctx, 4); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSQLSrv(ctx)
	if err != nil || !got.Enabled || got.AcceptedBy != 4 || got.AcceptedAt.IsZero() {
		t.Fatalf("after enabling = %+v, %v", got, err)
	}
	if err := s.EnableSQLSrv(ctx, 9); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.GetSQLSrv(ctx); again.AcceptedBy != 4 || !again.AcceptedAt.Equal(got.AcceptedAt) {
		t.Errorf("enabling again = %+v; want the first acceptance kept", again)
	}
	if err := s.DisableSQLSrv(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSQLSrv(ctx); got.Enabled || got.AcceptedBy != 4 {
		t.Errorf("after disabling = %+v; want off, with the acceptance kept", got)
	}

	for _, v := range []string{"8.3", "8.4"} {
		if err := s.AddPHPVersion(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetPHPSQLSrv(ctx, "8.4", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPHPSQLSrv(ctx, "7.4", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a version not installed = %v", err)
	}
	if m, err := s.PHPSQLSrv(ctx); err != nil || len(m) != 2 || m["8.3"] || !m["8.4"] {
		t.Errorf("per-version sqlsrv = %v, %v", m, err)
	}
}
