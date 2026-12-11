package state

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestCronJobs(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	l := multiSiteLimits()
	l.MaxCronJobs = 2
	o, err := s.CreateOwner(ctx, "acme", l)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetLimits(ctx, o.ID); got.MaxCronJobs != 2 {
		t.Errorf("max cron jobs = %d, want 2", got.MaxCronJobs)
	}
	v, err := s.CreateVhost(ctx, o.ID, "8.3", "a.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}

	wp := CronJob{VhostN: v.N, Schedule: "every 5m", Script: "public/wp-cron.php", Enabled: true}
	id1, err := s.CreateCronJob(ctx, wp)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.CreateCronJob(ctx, CronJob{VhostN: v.N, Schedule: "every 1m", Script: "artisan", Args: []string{"schedule:run", "--quiet"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateCronJob(ctx, wp)
	wantLimit(t, err, ResourceCronJobs, 2)

	jobs, err := s.ListCronJobs(ctx, v.N)
	if err != nil || len(jobs) != 2 || jobs[0].ID != id1 || jobs[0].Args != nil ||
		!slices.Equal(jobs[1].Args, []string{"schedule:run", "--quiet"}) {
		t.Fatalf("ListCronJobs = %+v, %v", jobs, err)
	}

	paused := jobs[1]
	paused.Enabled, paused.Schedule = false, "hourly at :15"
	if err := s.UpdateCronJob(ctx, paused); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetCronJob(ctx, id2); err != nil || got.Enabled || got.Schedule != "hourly at :15" {
		t.Errorf("after update = %+v, %v", got, err)
	}

	if err := s.DeleteCronJob(ctx, id1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetCronJob(ctx, id1); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted job: %v", err)
	}
	if err := s.DeleteCronJob(ctx, id1); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice: %v", err)
	}
	id3, err := s.CreateCronJob(ctx, wp)
	if err != nil || id3 <= id2 {
		t.Errorf("a new job reused an ID: %d after %d, %v", id3, id2, err)
	}
}
