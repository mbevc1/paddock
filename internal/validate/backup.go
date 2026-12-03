package validate

import (
	"path"
	"regexp"
	"strings"
)

// backupSegmentPattern is one folder name of a backup location.
var backupSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// systemDirs hold the tenants', Paddock's or the system's own files, or are writable by
// everyone; a backup location lies outside them (§17.2).
var systemDirs = []string{"/srv/www", "/srv/jail", "/var/lib/paddock", "/etc", "/run", "/proc", "/sys", "/dev",
	"/boot", "/usr", "/tmp", "/var/tmp"}

// BackupLocation checks a backup location: a clean absolute path of plain folder names outside
// systemDirs. Whether it exists, holds anything else or allows hard links is the agent's
// check on the host.
func BackupLocation(p string) error {
	if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || len(p) > 255 {
		return invalid("backup location %q must be a clean absolute path below /", p)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if !backupSegmentPattern.MatchString(seg) || seg == "." || seg == ".." {
			return invalid("backup location %q may hold only letters, digits, dots, dashes and underscores", p)
		}
	}
	for _, d := range systemDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return invalid("backup location %q lies in %s", p, d)
		}
	}
	return nil
}

var backupPlanPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)

// BackupPlanName checks a backup plan's name, such as "nightly" or "weekly-offsite".
func BackupPlanName(name string) error {
	if !backupPlanPattern.MatchString(name) {
		return invalid("plan name %q: start with a letter or digit, then up to 39 letters, digits, dots, dashes or underscores", name)
	}
	return nil
}
