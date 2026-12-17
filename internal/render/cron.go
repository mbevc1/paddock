package render

import (
	"fmt"
	"path"
	"strconv"

	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/validate"
)

// CronRuntimeMax bounds one run of a cron job; systemd stops a run that takes longer.
const CronRuntimeMax = "1h"

// CronJob is the validated description of one cron job.
type CronJob struct {
	id       int64
	schedule validate.CronSchedule
	script   string
	args     []string
}

// NewCronJob validates a job's ID, schedule, script and arguments.
func NewCronJob(id int64, schedule, script string, args []string) (CronJob, error) {
	if id < 1 {
		return CronJob{}, fmt.Errorf("%w: cron job ID %d", validate.ErrInvalid, id)
	}
	s, err := validate.ParseCronSchedule(schedule)
	if err != nil {
		return CronJob{}, err
	}
	if err := validate.CronScript(script); err != nil {
		return CronJob{}, err
	}
	if err := validate.CronArgs(args); err != nil {
		return CronJob{}, err
	}
	return CronJob{id: id, schedule: s, script: script, args: append([]string(nil), args...)}, nil
}

// ID returns the job's ID.
func (j CronJob) ID() int64 { return j.id }

// onCalendar renders the schedule as systemd's OnCalendar=, in the server's time zone.
func (j CronJob) onCalendar() string {
	s := j.schedule
	switch s.Kind {
	case "every":
		if s.Every == 1 {
			return "*:*:00"
		}
		return fmt.Sprintf("*:0/%d:00", s.Every)
	case "hourly":
		return fmt.Sprintf("*:%02d:00", s.Minute)
	case "daily":
		return fmt.Sprintf("*-*-* %02d:%02d:00", s.Hour, s.Minute)
	}
	return fmt.Sprintf("%s *-*-* %02d:%02d:00", s.Weekday, s.Hour, s.Minute)
}

// CronUnitPrefix starts the name of every cron unit of the vhost.
func (v Vhost) CronUnitPrefix() string { return "paddock-cron-" + v.id + "-" }

// CronUnit returns a job's unit name without its suffix, for example "paddock-cron-v00012-3".
func (v Vhost) CronUnit(id int64) string { return v.CronUnitPrefix() + strconv.FormatInt(id, 10) }

// CronUnits renders a job's service, which runs the script with the vhost's PHP CLI in the
// vhost's sandbox, and its timer.
func CronUnits(v Vhost, j CronJob) ([]File, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	if j.id == 0 {
		return nil, ErrUnvalidated
	}
	unit := v.CronUnit(j.id)
	dir := path.Dir("/" + j.script)
	if dir == "/" {
		dir = ""
	}
	data := map[string]any{
		"ID": v.id, "OwnerID": v.ownerID, "FPM": true, "Mail": true, "JobID": j.id, "Unit": unit, "Tag": v.php.Tag(),
		"Dir": dir, "Script": j.script, "Args": j.args, "DBSocket": mariadb.Socket,
		"MemoryLimitMB": v.phpSettings.MemoryLimitMB, "RuntimeMax": CronRuntimeMax,
		"Schedule": j.schedule.String(), "OnCalendar": j.onCalendar(),
		// A delay must stay well inside the interval, so only runs at least 5 minutes apart
		// are spread.
		"Spread":      j.schedule.Kind != "every" || j.schedule.Every >= 5,
		"Library":     v.libraryData(),
		"LibraryPath": v.LibraryPath(),
	}
	service, err := file("/etc/systemd/system/"+unit+".service", "cron-service.tmpl", data)
	if err != nil {
		return nil, err
	}
	timer, err := file("/etc/systemd/system/"+unit+".timer", "cron-timer.tmpl", data)
	if err != nil {
		return nil, err
	}
	return []File{service, timer}, nil
}
