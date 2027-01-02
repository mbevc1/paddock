package render

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/validate"
)

func TestCronCalendarAndSpread(t *testing.T) {
	v, _ := reference(t)
	for schedule, want := range map[string]struct {
		calendar string
		spread   bool
	}{
		"every 1m":               {"*:*:00", false},
		"every 2m":               {"*:0/2:00", false},
		"every 15m":              {"*:0/15:00", true},
		"hourly at :07":          {"*:07:00", true},
		"daily at 03:30":         {"*-*-* 03:30:00", true},
		"weekly on Sun at 23:05": {"Sun *-*-* 23:05:00", true},
	} {
		job, err := NewCronJob(1, schedule, "public/wp-cron.php", nil)
		if err != nil {
			t.Fatal(err)
		}
		files, err := CronUnits(v, job)
		if err != nil {
			t.Fatal(err)
		}
		timer := string(files[1].Data)
		if !strings.Contains(timer, "OnCalendar="+want.calendar+"\n") || strings.Contains(timer, "RandomizedDelaySec") != want.spread {
			t.Errorf("%s renders:\n%s", schedule, timer)
		}
	}
}

func TestCronJobWorkingDirectory(t *testing.T) {
	v, _ := reference(t)
	for script, want := range map[string]string{"artisan": "WorkingDirectory=/srv/www/v00012\n", "public/wp-cron.php": "WorkingDirectory=/srv/www/v00012/public\n"} {
		job, _ := NewCronJob(2, "hourly at :00", script, nil)
		files, err := CronUnits(v, job)
		if err != nil || !strings.Contains(string(files[0].Data), want) || files[0].Path != "/etc/systemd/system/paddock-cron-v00012-2.service" {
			t.Errorf("%s: %s\n%s, %v", script, files[0].Path, files[0].Data, err)
		}
	}
}

func TestNewCronJobRefusesWhatValidateRefuses(t *testing.T) {
	for _, tc := range []struct {
		id       int64
		schedule string
		script   string
		args     []string
	}{
		{0, "every 5m", "x.php", nil},
		{1, "*:0/5", "x.php", nil},
		{1, "every 5m", "../x.php", nil},
		{1, "every 5m", "x.php", []string{"$HOME"}},
	} {
		if _, err := NewCronJob(tc.id, tc.schedule, tc.script, tc.args); !errors.Is(err, validate.ErrInvalid) {
			t.Errorf("NewCronJob(%+v) = %v", tc, err)
		}
	}
	v, _ := reference(t)
	if _, err := CronUnits(v, CronJob{}); !errors.Is(err, ErrUnvalidated) {
		t.Errorf("CronUnits with a zero job: %v", err)
	}
}

func TestWriterList(t *testing.T) {
	w := Writer{Root: t.TempDir()}
	for _, name := range []string{"paddock-cron-v00012-1.service", "paddock-cron-v00012-1.timer", "paddock-cron-v00013-1.timer", "other.service"} {
		if _, err := w.Write(File{Path: "/etc/systemd/system/" + name, Data: []byte("x"), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(w.Root, "etc/systemd/system/paddock-cron-v00012-9.service.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := w.List("/etc/systemd/system", "paddock-cron-v00012-")
	if err != nil || !slices.Equal(got, []string{"/etc/systemd/system/paddock-cron-v00012-1.service", "/etc/systemd/system/paddock-cron-v00012-1.timer"}) {
		t.Errorf("List = %q, %v", got, err)
	}
	if got, err := w.List("/etc/missing", "x"); err != nil || got != nil {
		t.Errorf("List of a missing dir = %q, %v", got, err)
	}
}

func TestSandboxPropertiesMatchTheDropIn(t *testing.T) {
	v, _ := reference(t)
	props, err := SandboxProperties(v)
	if err != nil {
		t.Fatal(err)
	}
	dropIns, err := SandboxDropIns(v)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields(strings.TrimPrefix(string(dropIns[0].Data), "[Service]"))
	got := strings.Fields(strings.Join(props, " "))
	if !slices.Equal(got, want) || !slices.Contains(props, "Slice=paddock-owner-3.slice") || !slices.Contains(props, "NoNewPrivileges=yes") {
		t.Errorf("properties = %q", props)
	}
}

func TestLibrarySandboxSeesTheLibraryAlone(t *testing.T) {
	props, err := LibrarySandboxProperties(3)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Slice=paddock-owner-3.slice",
		"TemporaryFileSystem=/srv/www /srv/jail /srv/lib /run/paddock",
		"BindPaths=/srv/www/lib/o00003 /srv/www/lib/o00003-transfer",
		"ReadWritePaths=/srv/www/lib/o00003 /srv/www/lib/o00003-transfer",
		"NoNewPrivileges=yes", "RestrictNamespaces=yes",
	} {
		if !slices.Contains(props, want) {
			t.Errorf("properties lack %q: %q", want, props)
		}
	}
	if _, err := LibrarySandboxProperties(0); err == nil {
		t.Error("a sandbox for owner 0")
	}
}

// Cron jobs run as unconfined_service_t, so only this stops one from taking the port of an app
// that is down.
func TestCronJobMayNotListen(t *testing.T) {
	v, _ := reference(t)
	j, err := NewCronJob(3, "daily at 03:30", "public/cron.php", nil)
	if err != nil {
		t.Fatal(err)
	}
	files, err := CronUnits(v, j)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nSystemCallFilter=~listen\n", "\nSystemCallErrorNumber=EPERM\n"} {
		if !strings.Contains(string(files[0].Data), want) {
			t.Errorf("the service lacks %q", strings.TrimSpace(want))
		}
	}
}
