package validate

import (
	"errors"
	"strings"
	"testing"
)

func TestBackupLocation(t *testing.T) {
	for _, ok := range []string{"/var/backups/paddock", "/mnt/backups", "/srv/backups", "/home/backup/paddock", "/data/paddock-backups_1"} {
		if err := BackupLocation(ok); err != nil {
			t.Errorf("BackupLocation(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/", "backups", "./backups", "/mnt/backups/", "/mnt//backups", "/mnt/../etc",
		"/srv/www", "/srv/www/v00001", "/srv/jail/x", "/var/lib/paddock/agent", "/etc/paddock", "/run/backups",
		"/proc/x", "/sys/x", "/dev/shm/b", "/tmp/b", "/var/tmp/b", "/usr/local/b", "/boot/b",
		"/mnt/back ups", "/mnt/back\nups", "/mnt/b\\c"} {
		if err := BackupLocation(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("BackupLocation(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestBackupPlanName(t *testing.T) {
	for _, ok := range []string{"nightly", "Weekly", "offsite-2", "a.b_c"} {
		if err := BackupPlanName(ok); err != nil {
			t.Errorf("BackupPlanName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "with space", "a/b", strings.Repeat("a", 41)} {
		if err := BackupPlanName(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("BackupPlanName(%q) = %v", bad, err)
		}
	}
}
