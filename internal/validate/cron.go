package validate

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Cron job bounds.
const (
	MaxCronArgs     = 10
	maxCronScript   = 200
	maxCronArgBytes = 200
)

var (
	// Each segment starts with a letter, digit or underscore, so no ".", "..", hidden file
	// or leading dash; the vhost directory is prefixed, so the path cannot leave it.
	cronScriptPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	// No space, quote, backslash, % or $: an argument goes into a unit's ExecStart= as it
	// is, where systemd would split, unquote or expand those.
	cronArgPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/=@,+-]+$`)
	cronTimePattern   = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
	cronMinutePattern = regexp.MustCompile(`^:([0-5][0-9])$`)
)

// CronScript checks a script path relative to the vhost directory, such as
// "public/wp-cron.php" or "artisan".
func CronScript(path string) error {
	if len(path) > maxCronScript || !cronScriptPattern.MatchString(path) {
		return invalid("script %q: give a path inside the vhost, such as public/wp-cron.php, using letters, digits, ., _, - and /", path)
	}
	return nil
}

// CronArgs checks a job's arguments.
func CronArgs(args []string) error {
	if len(args) > MaxCronArgs {
		return invalid("at most %d arguments", MaxCronArgs)
	}
	return argWords(args)
}

// argWords checks arguments that go into a unit's ExecStart= as they are.
func argWords(args []string) error {
	for _, a := range args {
		if len(a) > maxCronArgBytes || !cronArgPattern.MatchString(a) {
			return invalid("argument %q: use letters, digits and . _ : / = @ , + -", a)
		}
	}
	return nil
}

// CronIntervals are the minute intervals an "every" schedule may use.
var CronIntervals = []int{1, 2, 5, 10, 15, 30}

// CronWeekdays are the day names a weekly schedule uses, as systemd spells them.
var CronWeekdays = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// CronSchedule is a parsed job schedule. Kind is "every", "hourly", "daily" or "weekly".
type CronSchedule struct {
	Kind    string
	Every   int
	Hour    int
	Minute  int
	Weekday string
}

// String returns the schedule in the form ParseCronSchedule reads.
func (c CronSchedule) String() string {
	switch c.Kind {
	case "every":
		return fmt.Sprintf("every %dm", c.Every)
	case "hourly":
		return fmt.Sprintf("hourly at :%02d", c.Minute)
	case "daily":
		return fmt.Sprintf("daily at %02d:%02d", c.Hour, c.Minute)
	}
	return fmt.Sprintf("weekly on %s at %02d:%02d", c.Weekday, c.Hour, c.Minute)
}

// ParseCronSchedule reads "every 5m", "hourly at :15", "daily at 03:30" or
// "weekly on Mon at 03:30", in the server's time zone.
func ParseCronSchedule(s string) (CronSchedule, error) {
	bad := invalid("schedule %q: use every Nm, hourly at :MM, daily at HH:MM or weekly on Day at HH:MM", s)
	f := strings.Fields(s)
	switch {
	case len(f) == 2 && f[0] == "every" && strings.HasSuffix(f[1], "m"):
		n, err := strconv.Atoi(strings.TrimSuffix(f[1], "m"))
		if err != nil || !slices.Contains(CronIntervals, n) {
			return CronSchedule{}, invalid("schedule %q: run every %v minutes", s, CronIntervals)
		}
		return CronSchedule{Kind: "every", Every: n}, nil
	case len(f) == 3 && f[0] == "hourly" && f[1] == "at":
		m := cronMinutePattern.FindStringSubmatch(f[2])
		if m == nil {
			return CronSchedule{}, bad
		}
		minute, _ := strconv.Atoi(m[1])
		return CronSchedule{Kind: "hourly", Minute: minute}, nil
	case len(f) == 3 && f[0] == "daily" && f[1] == "at":
		hour, minute, ok := cronTime(f[2])
		if !ok {
			return CronSchedule{}, bad
		}
		return CronSchedule{Kind: "daily", Hour: hour, Minute: minute}, nil
	case len(f) == 5 && f[0] == "weekly" && f[1] == "on" && f[3] == "at":
		hour, minute, ok := cronTime(f[4])
		if !ok || !slices.Contains(CronWeekdays, f[2]) {
			return CronSchedule{}, bad
		}
		return CronSchedule{Kind: "weekly", Weekday: f[2], Hour: hour, Minute: minute}, nil
	}
	return CronSchedule{}, bad
}

func cronTime(s string) (hour, minute int, ok bool) {
	m := cronTimePattern.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	hour, _ = strconv.Atoi(m[1])
	minute, _ = strconv.Atoi(m[2])
	return hour, minute, true
}

// Last returns the latest time at or before t, to the minute and in t's time zone, at which the
// schedule falls due. "every Nm" falls due at the minutes of each hour divisible by N, as
// systemd's *:0/N does.
func (c CronSchedule) Last(t time.Time) time.Time {
	t = t.Truncate(time.Minute)
	at := func(day time.Time) time.Time {
		return time.Date(day.Year(), day.Month(), day.Day(), c.Hour, c.Minute, 0, 0, t.Location())
	}
	switch c.Kind {
	case "every":
		return t.Add(-time.Duration(t.Minute()%c.Every) * time.Minute)
	case "hourly":
		last := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), c.Minute, 0, 0, t.Location())
		if last.After(t) {
			last = last.Add(-time.Hour)
		}
		return last
	case "daily":
		last := at(t)
		if last.After(t) {
			last = at(t.AddDate(0, 0, -1))
		}
		return last
	}
	want := time.Weekday((slices.Index(CronWeekdays, c.Weekday) + 1) % 7)
	for back := 0; back <= 7; back++ {
		day := t.AddDate(0, 0, -back)
		if last := at(day); day.Weekday() == want && !last.After(t) {
			return last
		}
	}
	return at(t.AddDate(0, 0, -7))
}

// Next returns the earliest time after t, to the minute and in t's time zone, at which the
// schedule falls due.
func (c CronSchedule) Next(t time.Time) time.Time {
	t = t.Truncate(time.Minute)
	switch c.Kind {
	case "every":
		return t.Add(time.Duration(c.Every-t.Minute()%c.Every) * time.Minute)
	case "hourly":
		return c.Last(t).Add(time.Hour)
	case "daily":
		last := c.Last(t)
		return time.Date(last.Year(), last.Month(), last.Day()+1, c.Hour, c.Minute, 0, 0, t.Location())
	}
	last := c.Last(t)
	return time.Date(last.Year(), last.Month(), last.Day()+7, c.Hour, c.Minute, 0, 0, t.Location())
}
