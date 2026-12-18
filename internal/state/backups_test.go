package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBackupSettings(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	got, err := s.GetBackupSettings(ctx)
	if err != nil || got != (BackupSettings{Location: "/var/backups/paddock", FloorPct: 15}) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	if err := s.SetBackupLocation(ctx, "/mnt/backups"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetBackupSettings(ctx); got.Location != "/mnt/backups" || got.FloorPct != 15 {
		t.Errorf("after a new location = %+v", got)
	}
	if err := s.SetBackupFloor(ctx, 5); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetBackupSettings(ctx); got.FloorPct != 5 || got.Location != "/mnt/backups" {
		t.Errorf("after a new floor = %+v", got)
	}
	for _, bad := range []int{-1, 91} {
		if err := s.SetBackupFloor(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Errorf("floor %d = %v", bad, err)
		}
	}
	if got, _ := s.GetBackupSettings(ctx); got.FloorPct != 5 {
		t.Errorf("a refused floor was recorded: %+v", got)
	}
}

func TestBackupRecords(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	at := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	start := func(folder string, plan int64, when time.Time) int64 {
		t.Helper()
		id, err := s.StartBackup(ctx, Backup{Item: VhostItem(12), PlanID: plan, Location: "/var/backups/paddock", Folder: folder, StartedAt: when})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	if _, err := s.LatestBackup(ctx, VhostItem(12), "/var/backups/paddock"); !errors.Is(err, ErrNotFound) {
		t.Errorf("latest of none = %v, want ErrNotFound", err)
	}
	one := start("v00012/20261203-030000", 0, at)
	if _, err := s.StartBackup(ctx, Backup{Item: VhostItem(12), Location: "/var/backups/paddock", Folder: "v00012/20261203-030000", StartedAt: at}); !errors.Is(err, ErrConflict) {
		t.Errorf("the same folder twice = %v, want ErrConflict", err)
	}
	if _, err := s.LatestBackup(ctx, VhostItem(12), "/var/backups/paddock"); !errors.Is(err, ErrNotFound) {
		t.Error("a running backup counts as the latest")
	}
	if err := s.FinishBackup(ctx, one, BackupOK, "", BackupStats{Files: 3, Linked: 1, Bytes: 42, Size: 1000}, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	two := start("v00012/20261204-030000", 0, at.Add(24*time.Hour))
	if err := s.FinishBackup(ctx, two, BackupFailed, "disk full", BackupStats{}, at.Add(24*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	three := start("v00012/20261205-030000", 7, at.Add(48*time.Hour))
	if err := s.FinishBackup(ctx, three, BackupOK, "", BackupStats{Files: 3, Linked: 3}, at.Add(48*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}

	latest, err := s.LatestBackup(ctx, VhostItem(12), "/var/backups/paddock")
	if err != nil || latest.ID != three || latest.PlanID != 7 || latest.Linked != 3 {
		t.Errorf("latest = %+v, %v", latest, err)
	}
	dbOnly := start("v00012/20261206-030000", 7, at.Add(72*time.Hour))
	if err := s.FinishBackup(ctx, dbOnly, BackupOK, "", BackupStats{Bytes: 9}, at.Add(72*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	if latest, _ := s.LatestBackup(ctx, VhostItem(12), "/var/backups/paddock"); latest.ID != three {
		t.Errorf("a backup without files is the latest to link to: %+v", latest)
	}
	if err := s.DeleteBackupRecord(ctx, dbOnly); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LatestBackup(ctx, VhostItem(12), "/mnt/backups"); !errors.Is(err, ErrNotFound) {
		t.Error("a backup in another location counts as the latest")
	}

	all, err := s.ListBackups(ctx, VhostItem(12))
	if err != nil || len(all) != 3 || all[0].ID != three || all[1].Result != BackupFailed || all[1].Error != "disk full" ||
		all[2].Bytes != 42 || all[2].Size != 1000 || all[0].Size != 0 || !all[2].FinishedAt.Equal(at.Add(time.Minute)) {
		t.Fatalf("list = %+v, %v", all, err)
	}

	byHand, err := s.KeptBackups(ctx, VhostItem(12), 0)
	if err != nil || len(byHand) != 1 || byHand[0].ID != one {
		t.Errorf("finished runs by hand = %+v, %v", byHand, err)
	}
	if err := s.DeleteBackupRecord(ctx, one); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.ListBackups(ctx, VhostItem(12)); len(all) != 2 {
		t.Errorf("after a delete = %+v", all)
	}
}

// Vhost, library and server backups are kept apart, so neither retention nor listing mixes
// them.
func TestBackupItems(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	at := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	start := func(item BackupItem, folder string) {
		t.Helper()
		id, err := s.StartBackup(ctx, Backup{Item: item, Location: "/b", Folder: folder, StartedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishBackup(ctx, id, BackupOK, "", BackupStats{Files: 1}, at); err != nil {
			t.Fatal(err)
		}
	}
	start(VhostItem(3), "v00003/a")
	start(LibraryItem(3), "o00003/a")
	start(ServerItem, "server/a")
	for _, item := range []BackupItem{VhostItem(3), LibraryItem(3), ServerItem} {
		list, err := s.ListBackups(ctx, item)
		if err != nil || len(list) != 1 || list[0].Item != item {
			t.Errorf("ListBackups(%+v) = %+v, %v", item, list, err)
		}
		if kept, _ := s.KeptBackups(ctx, item, 0); len(kept) != 1 {
			t.Errorf("KeptBackups(%+v) = %+v", item, kept)
		}
		if b, err := s.LatestBackup(ctx, item, "/b"); err != nil || b.Item != item {
			t.Errorf("LatestBackup(%+v) = %+v, %v", item, b, err)
		}
	}
	if _, err := s.StartBackup(ctx, Backup{Item: BackupItem{VhostN: 3, OwnerID: 3}, Location: "/b", Folder: "x/a", StartedAt: at}); !errors.Is(err, ErrConflict) {
		t.Errorf("a backup of a vhost and a library: %v", err)
	}
}
