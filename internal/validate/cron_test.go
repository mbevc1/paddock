package validate

import (
	"errors"
	"strings"
	"testing"
)

func TestCronScript(t *testing.T) {
	for _, ok := range []string{"artisan", "public/wp-cron.php", "private/app/bin/run_task.php", "_jobs/x-1.php"} {
		if err := CronScript(ok); err != nil {
			t.Errorf("CronScript(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/etc/passwd", "../v00002/x.php", "public/../../x.php", "./x.php", ".env",
		"public/.hidden.php", "-x.php", "a//b.php", "a/", "x y.php", "x;rm.php", "x$y.php", "x%n.php", strings.Repeat("a", 201)} {
		if err := CronScript(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("CronScript(%q) = %v, want invalid", bad, err)
		}
	}
}

func TestCronArgs(t *testing.T) {
	if err := CronArgs([]string{"schedule:run", "--quiet", "--queue=emails,sms", "user@example.com", "+1", "path/to/x.json"}); err != nil {
		t.Errorf("CronArgs = %v", err)
	}
	for _, bad := range [][]string{{""}, {"a b"}, {"$HOME"}, {"%n"}, {`"x"`}, {`a\b`}, {"a;b"}, {"a`b`"}, {"a\nb"},
		make([]string, MaxCronArgs+1)} {
		if err := CronArgs(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("CronArgs(%q) = %v, want invalid", bad, err)
		}
	}
}

func TestParseCronSchedule(t *testing.T) {
	for in, want := range map[string]CronSchedule{
		"every 1m":               {Kind: "every", Every: 1},
		"every 30m":              {Kind: "every", Every: 30},
		"hourly at :05":          {Kind: "hourly", Minute: 5},
		"daily at 03:30":         {Kind: "daily", Hour: 3, Minute: 30},
		"weekly on Sun at 23:59": {Kind: "weekly", Weekday: "Sun", Hour: 23, Minute: 59},
	} {
		got, err := ParseCronSchedule(in)
		if err != nil || got != want || got.String() != in {
			t.Errorf("ParseCronSchedule(%q) = %+v (%q), %v", in, got, got.String(), err)
		}
	}
	for _, bad := range []string{"", "every 3m", "every 0m", "every 5", "every m", "hourly at 5", "hourly at :60",
		"daily at 24:00", "daily at 3:30", "weekly on Funday at 03:00", "weekly on mon at 03:00", "*:0/5",
		"daily at 03:30; rm", "Mon *-*-* 03:00"} {
		if _, err := ParseCronSchedule(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseCronSchedule(%q) = %v, want invalid", bad, err)
		}
	}
}
