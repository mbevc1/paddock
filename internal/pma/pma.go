// Package pma describes phpMyAdmin releases: which ones Paddock installs, where they are
// published, and which PHP versions run them.
package pma

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// Major is the phpMyAdmin major version Paddock's sign-on and config support. A newer major
// needs a Paddock release before it can be installed.
const Major = 5

// Published locations of the release index and the release files.
const (
	IndexURL = "https://www.phpmyadmin.net/home_page/version.json"
	FilesURL = "https://files.phpmyadmin.net/phpMyAdmin"
)

// Version is a validated phpMyAdmin release version.
type Version struct {
	parts [3]int
}

// ParseVersion validates a version such as "5.2.1".
func ParseVersion(s string) (Version, error) {
	if err := validate.PMAVersion(s); err != nil {
		return Version{}, err
	}
	var v Version
	for i, p := range strings.Split(s, ".") {
		v.parts[i], _ = strconv.Atoi(p)
	}
	return v, nil
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.parts[0], v.parts[1], v.parts[2])
}

// IsZero reports a Version not built by ParseVersion.
func (v Version) IsZero() bool { return v == Version{} }

// Major returns the major version.
func (v Version) Major() int { return v.parts[0] }

// Less reports whether v is older than o.
func (v Version) Less(o Version) bool {
	for i := range v.parts {
		if v.parts[i] != o.parts[i] {
			return v.parts[i] < o.parts[i]
		}
	}
	return false
}

// Supported reports whether Paddock can install v.
func (v Version) Supported() bool { return v.parts[0] == Major }

// Dir is the top-level folder of the release archive.
func (v Version) Dir() string { return "phpMyAdmin-" + v.String() + "-all-languages" }

// Archive is the release archive's file name.
func (v Version) Archive() string { return v.Dir() + ".tar.gz" }

// ArchiveURL returns where the release archive is published below base, normally FilesURL;
// its signature is the same URL with ".asc" appended.
func (v Version) ArchiveURL(base string) string {
	return strings.TrimSuffix(base, "/") + "/" + v.String() + "/" + v.Archive()
}

// Release is one entry of the release index.
type Release struct {
	Version Version
	Date    string
	// PHPVersions is the PHP constraint as published, for example ">=7.2,<8.4".
	PHPVersions string
}

// RunsOn reports whether the release supports PHP version php, such as "8.3". An empty or
// unreadable constraint supports nothing, so a release is never paired with a PHP version
// its maintainers have not named.
func (r Release) RunsOn(php string) bool {
	have, err := phpParts(php)
	if err != nil || strings.TrimSpace(r.PHPVersions) == "" {
		return false
	}
	for _, c := range strings.Split(r.PHPVersions, ",") {
		ok, err := satisfies(have, strings.TrimSpace(c))
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func phpParts(s string) ([3]int, error) {
	var out [3]int
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return out, fmt.Errorf("version %q", s)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("version %q", s)
		}
		out[i] = n
	}
	return out, nil
}

func compare(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func satisfies(have [3]int, c string) (bool, error) {
	for _, op := range []string{">=", "<=", "==", ">", "<", "="} {
		rest, ok := strings.CutPrefix(c, op)
		if !ok {
			continue
		}
		want, err := phpParts(strings.TrimSpace(rest))
		if err != nil {
			return false, err
		}
		cmp := compare(have, want)
		switch op {
		case ">=":
			return cmp >= 0, nil
		case "<=":
			return cmp <= 0, nil
		case ">":
			return cmp > 0, nil
		case "<":
			return cmp < 0, nil
		default:
			return cmp == 0, nil
		}
	}
	return false, fmt.Errorf("constraint %q", c)
}

// maxIndex bounds the release index, which is a few kilobytes.
const maxIndex = 1 << 20

// ParseIndex reads the release index. Entries with a version that is not a final release are
// skipped.
func ParseIndex(b []byte) ([]Release, error) {
	if len(b) > maxIndex {
		return nil, fmt.Errorf("release index is larger than %d bytes", maxIndex)
	}
	var doc struct {
		Releases []struct {
			Version     string `json:"version"`
			Date        string `json:"date"`
			PHPVersions string `json:"php_versions"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("reading the release index: %w", err)
	}
	var out []Release
	for _, r := range doc.Releases {
		v, err := ParseVersion(r.Version)
		if err != nil {
			continue
		}
		out = append(out, Release{Version: v, Date: r.Date, PHPVersions: r.PHPVersions})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("release index lists no releases")
	}
	return out, nil
}

// Newest returns the newest release Paddock supports, and the newest release of a later major
// version, if the index has one.
func Newest(releases []Release) (supported Release, newer *Release) {
	for _, r := range releases {
		switch {
		case r.Version.Supported():
			if supported.Version.IsZero() || supported.Version.Less(r.Version) {
				supported = r
			}
		case r.Version.Major() > Major:
			if newer == nil || newer.Version.Less(r.Version) {
				newer = &r
			}
		}
	}
	return supported, newer
}
