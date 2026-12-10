package api

import (
	"runtime/debug"
	"testing"
	"time"
)

func TestNewBuild(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: "go1.27.5", Settings: []debug.BuildSetting{
		{Key: "GOOS", Value: "linux"},
		{Key: "GOARCH", Value: "arm64"},
		{Key: "vcs.revision", Value: "0ad5c3f9ec58bb2fa1c8ea7fa415d86b5387d6dc"},
		{Key: "vcs.time", Value: "2026-12-10T17:19:07Z"},
		{Key: "vcs.modified", Value: "true"},
	}}
	got := NewBuild("0.32.2", info, true)
	want := Build{Version: "0.32.2", Commit: "0ad5c3f9ec58bb2fa1c8ea7fa415d86b5387d6dc", Time: time.Date(2026, 12, 10, 17, 19, 7, 0, time.UTC),
		Modified: true, Go: "go1.27.5", Platform: "linux/arm64"}
	if got != want {
		t.Errorf("build = %+v, want %+v", got, want)
	}
	if got.ShortCommit() != "0ad5c3f" {
		t.Errorf("short commit = %q", got.ShortCommit())
	}

	bare := NewBuild("dev", &debug.BuildInfo{GoVersion: "go1.27.5"}, true)
	if bare.Commit != "" || !bare.Time.IsZero() || bare.Modified || bare.ShortCommit() != "" || bare.Go != "go1.27.5" || bare.Platform == "" {
		t.Errorf("without a VCS stamp, build = %+v", bare)
	}
	if none := NewBuild("dev", nil, false); none.Version != "dev" || none.Go == "" || none.Platform == "" {
		t.Errorf("without build info, build = %+v", none)
	}
}
