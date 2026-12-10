package api

import (
	"runtime"
	"runtime/debug"
	"time"
)

// Build describes a Paddock binary: its release version and what the Go toolchain stamped
// into it. Commit and Time are empty when the binary was built outside a git checkout.
type Build struct {
	Version  string    `json:"version"`
	Commit   string    `json:"commit,omitempty"`
	Time     time.Time `json:"time,omitzero"`
	Modified bool      `json:"modified,omitempty"`
	Go       string    `json:"go"`
	Platform string    `json:"platform"`
}

// CurrentBuild describes the running binary.
func CurrentBuild(version string) Build {
	info, ok := debug.ReadBuildInfo()
	return NewBuild(version, info, ok)
}

// NewBuild describes a binary from its build info; ok is false when there is none.
func NewBuild(version string, info *debug.BuildInfo, ok bool) Build {
	b := Build{Version: version, Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if !ok || info == nil {
		return b
	}
	if info.GoVersion != "" {
		b.Go = info.GoVersion
	}
	var goos, goarch string
	for _, s := range info.Settings {
		switch s.Key {
		case "GOOS":
			goos = s.Value
		case "GOARCH":
			goarch = s.Value
		case "vcs.revision":
			b.Commit = s.Value
		case "vcs.time":
			b.Time, _ = time.Parse(time.RFC3339, s.Value)
		case "vcs.modified":
			b.Modified = s.Value == "true"
		}
	}
	if goos != "" && goarch != "" {
		b.Platform = goos + "/" + goarch
	}
	return b
}

// ShortCommit returns the commit's first seven characters, as git shows it.
func (b Build) ShortCommit() string {
	if len(b.Commit) > 7 {
		return b.Commit[:7]
	}
	return b.Commit
}
