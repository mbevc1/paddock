package state

import (
	"context"
	"testing"
)

func TestDBSettings(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if got, err := s.DBSettings(ctx); err != nil || len(got) != 0 {
		t.Fatalf("a fresh store has settings: %v, %v", got, err)
	}
	for _, kv := range [][2]string{{"max_connections", "300"}, {"slow_query_log", "ON"}, {"max_connections", "400"}} {
		if err := s.SetDBSetting(ctx, kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetDBSetting(ctx, "slow_query_log", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DBSettings(ctx); err != nil || len(got) != 1 || got["max_connections"] != "400" {
		t.Errorf("settings = %v, %v", got, err)
	}
}
