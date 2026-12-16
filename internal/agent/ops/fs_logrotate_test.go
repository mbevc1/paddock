package ops

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func logsDir(t *testing.T, hfs *HostFS) string {
	t.Helper()
	dir := filepath.Join(hfs.Root, BaseWWW, "v00001", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func putLog(t *testing.T, dir, name, data string, mtime time.Time) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestRotateLogsOnceADayOrWhenLarge(t *testing.T) {
	hfs, _ := testFS(t)
	dir := logsDir(t, hfs)
	uid := os.Getuid()
	names := []string{"access.log", "error.log", "php-fpm.log"}
	day := time.Date(2026, 12, 16, 9, 30, 0, 0, time.UTC)
	putLog(t, dir, "access.log", "GET /\n", time.Time{})
	putLog(t, dir, "error.log", "", time.Time{})

	got, err := hfs.RotateLogs(BaseWWW, "v00001", uid, day, names, 1<<20)
	if err != nil || !slices.Equal(got, []string{"access.log"}) {
		t.Fatalf("first rotation = %q, %v", got, err)
	}
	if want := []string{"access.log-20261216", "error.log"}; !slices.Equal(dirNames(t, dir), want) {
		t.Errorf("after the first rotation %q, want %q (an empty log stays)", dirNames(t, dir), want)
	}

	putLog(t, dir, "access.log", "GET /again\n", time.Time{})
	if got, err := hfs.RotateLogs(BaseWWW, "v00001", uid, day.Add(time.Hour), names, 1<<20); err != nil || len(got) != 0 {
		t.Errorf("a small log rotated twice in a day: %q, %v", got, err)
	}
	putLog(t, dir, "access.log", string(bytes.Repeat([]byte("x"), 64)), time.Time{})
	if got, err := hfs.RotateLogs(BaseWWW, "v00001", uid, day.Add(2*time.Hour), names, 64); err != nil || !slices.Equal(got, []string{"access.log"}) {
		t.Errorf("a log at the size limit did not rotate: %q, %v", got, err)
	}
	if !slices.Contains(dirNames(t, dir), "access.log-20261216-113000") {
		t.Errorf("a second rotation in a day is not named by its time: %q", dirNames(t, dir))
	}
	putLog(t, dir, "access.log", "next day\n", time.Time{})
	if got, err := hfs.RotateLogs(BaseWWW, "v00001", uid, day.Add(24*time.Hour), names, 1<<20); err != nil || !slices.Equal(got, []string{"access.log"}) {
		t.Errorf("the next day's rotation = %q, %v", got, err)
	}
}

func TestRotateLogsLeavesLinksAlone(t *testing.T) {
	hfs, _ := testFS(t)
	dir := logsDir(t, hfs)
	uid := os.Getuid()
	outside := filepath.Join(hfs.Root, "secret")
	putLog(t, hfs.Root, "secret", "keep\n", time.Time{})
	if err := os.Symlink(outside, filepath.Join(dir, "access.log")); err != nil {
		t.Fatal(err)
	}
	putLog(t, dir, "error.log", "boom\n", time.Time{})
	if err := os.Link(filepath.Join(dir, "error.log"), filepath.Join(hfs.Root, "hardlink")); err != nil {
		t.Fatal(err)
	}
	got, err := hfs.RotateLogs(BaseWWW, "v00001", uid, time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC), []string{"access.log", "error.log"}, 1<<20)
	if err == nil || len(got) != 0 {
		t.Errorf("rotation of a symlink and a hard link = %q, %v; want both refused", got, err)
	}
	if want := []string{"access.log", "error.log"}; !slices.Equal(dirNames(t, dir), want) {
		t.Errorf("logs dir = %q, want %q", dirNames(t, dir), want)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep\n" {
		t.Errorf("the symlink's target changed: %q, %v", b, err)
	}
}

func TestTidyLogsCompressesAndExpires(t *testing.T) {
	hfs, chowns := testFS(t)
	dir := logsDir(t, hfs)
	uid := os.Getuid()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	settled := now.Add(-time.Hour)
	putLog(t, dir, "access.log", "current\n", time.Time{})
	putLog(t, dir, "access.log-20261216", "rotated\n", settled)
	putLog(t, dir, "access.log-20261216-115900", "still being written\n", now.Add(-time.Minute))
	putLog(t, dir, "access.log-20261115.gz", "old", now.Add(-31*24*time.Hour))
	putLog(t, dir, "access.log-20261117.gz", "recent", now.Add(-29*24*time.Hour))
	putLog(t, dir, "access.log-20261201.gz.tmp", "partial", now.Add(-time.Hour))
	putLog(t, dir, "notes.txt", "mine", now.Add(-90*24*time.Hour))
	putLog(t, dir, "access.log-mine.txt", "also mine", now.Add(-90*24*time.Hour))
	*chowns = nil

	if err := hfs.TidyLogs(BaseWWW, "v00001", uid, now, []string{"access.log"}, 5*time.Minute, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	want := []string{"access.log", "access.log-20261117.gz", "access.log-20261216-115900", "access.log-20261216.gz", "access.log-mine.txt", "notes.txt"}
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("logs dir = %q, want %q", got, want)
	}
	f, err := os.Open(filepath.Join(dir, "access.log-20261216.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(zr); err != nil || string(b) != "rotated\n" {
		t.Errorf("compressed copy = %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "access.log-20261216.gz")); err != nil || !fi.ModTime().Equal(settled) || fi.Mode().Perm() != 0o600 {
		t.Errorf("compressed copy = %v, %v; want the rotated copy's time and mode 0600", fi, err)
	}
	if len(*chowns) != 1 || (*chowns)[0].uid != uid {
		t.Errorf("chowns = %v; want the compressed copy given to the vhost user", *chowns)
	}
}
