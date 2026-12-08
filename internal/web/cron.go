package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/validate"
)

// CronForm is the job form's values: Every is "every:N", "hourly", "daily" or "weekly", At is
// HH:MM, and Day a weekday as systemd spells it.
type CronForm struct {
	Script, Args, Every, At, Day string
}

var newCronForm = CronForm{Every: "every:5", At: "03:00", Day: validate.CronWeekdays[0]}

// cronFormFor fills the form from a job; a schedule the form cannot show falls back to the
// new-job defaults for it.
func cronFormFor(j ops.CronJobView) CronForm {
	f := scheduleForm(newCronForm, j.Schedule)
	f.Script, f.Args = j.Script, strings.Join(j.Args, " ")
	return f
}

// scheduleForm sets f's schedule fields from schedule, or leaves f's when it cannot be read.
func scheduleForm(f CronForm, schedule string) CronForm {
	c, err := validate.ParseCronSchedule(schedule)
	if err != nil {
		return f
	}
	switch c.Kind {
	case "every":
		f.Every = "every:" + strconv.Itoa(c.Every)
	case "hourly":
		f.Every, f.At = "hourly", fmt.Sprintf("00:%02d", c.Minute)
	default:
		f.Every, f.At = c.Kind, fmt.Sprintf("%02d:%02d", c.Hour, c.Minute)
		if c.Kind == "weekly" {
			f.Day = c.Weekday
		}
	}
	return f
}

// cronSchedule builds a schedule from the form: "every:N", "hourly", "daily" or "weekly",
// with a time (HH:MM; hourly uses only its minutes) and a weekday. The agent validates it.
func cronSchedule(r *http.Request) string {
	at := r.PostFormValue("at")
	if at == "" {
		at = "00:00"
	}
	switch kind := r.PostFormValue("every"); {
	case strings.HasPrefix(kind, "every:"):
		return "every " + strings.TrimPrefix(kind, "every:") + "m"
	case kind == "hourly":
		_, minute, _ := strings.Cut(at, ":")
		return "hourly at :" + minute
	case kind == "weekly":
		return "weekly on " + r.PostFormValue("day") + " at " + at
	default:
		return "daily at " + at
	}
}

func (s *Server) createCron(w http.ResponseWriter, r *http.Request) {
	args := ops.CronJobArgs{VhostID: r.PathValue("id"), Schedule: cronSchedule(r),
		Script: strings.TrimSpace(r.PostFormValue("script")), Args: strings.Fields(r.PostFormValue("args")), Enabled: true}
	s.simpleAction(w, r, "cron.create", args, "Cron job added.")
}

func cronRef(r *http.Request) (ops.CronJobRef, bool) {
	id, err := strconv.ParseInt(r.PathValue("job"), 10, 64)
	return ops.CronJobRef{VhostID: r.PathValue("id"), JobID: id}, err == nil && id > 0
}

func (s *Server) runCron(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.simpleAction(w, r, "cron.run", ref, "Cron job started; its log shows the output once it runs.")
}

func (s *Server) deleteCron(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.simpleAction(w, r, "cron.delete", ref, "Cron job deleted.")
}

// cronJob returns the job ref names, or false when the vhost has no such job.
func (s *Server) cronJob(w http.ResponseWriter, r *http.Request, ref ops.CronJobRef) (ops.CronJobView, bool) {
	var jobs []ops.CronJobView
	if err := s.agentCall(r, "cron.list", ops.VhostIDArgs{VhostID: ref.VhostID}, &jobs); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return ops.CronJobView{}, false
	}
	for _, j := range jobs {
		if j.ID == ref.JobID {
			return j, true
		}
	}
	http.NotFound(w, r)
	return ops.CronJobView{}, false
}

// CronEditData is what the job edit page shows.
type CronEditData struct {
	Vhost ops.VhostView
	Job   ops.CronJobView
	Form  CronForm
}

func (s *Server) cronEditPage(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var d CronEditData
	if err := s.agentCall(r, "vhost.get", ops.VhostIDArgs{VhostID: ref.VhostID}, &d.Vhost); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return
	}
	if d.Job, ok = s.cronJob(w, r, ref); !ok {
		return
	}
	d.Form = cronFormFor(d.Job)
	s.render(w, r, http.StatusOK, "cron_edit.html", Page{Title: "Edit cron job · " + d.Vhost.Primary, Data: d})
}

// updateCron replaces a job's schedule, script and arguments, keeping it paused or running.
func (s *Server) updateCron(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	j, ok := s.cronJob(w, r, ref)
	if !ok {
		return
	}
	args := ops.CronJobArgs{VhostID: ref.VhostID, JobID: j.ID, Schedule: cronSchedule(r),
		Script: strings.TrimSpace(r.PostFormValue("script")), Args: strings.Fields(r.PostFormValue("args")), Enabled: j.Enabled}
	s.simpleAction(w, r, "cron.update", args, "Cron job saved.")
}

// setCronEnabled pauses or resumes a job, keeping its schedule, script and arguments.
func (s *Server) setCronEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref, ok := cronRef(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		j, ok := s.cronJob(w, r, ref)
		if !ok {
			return
		}
		args := ops.CronJobArgs{VhostID: ref.VhostID, JobID: j.ID, Schedule: j.Schedule, Script: j.Script, Args: j.Args, Enabled: enabled}
		flash := "Cron job paused."
		if enabled {
			flash = "Cron job resumed."
		}
		s.simpleAction(w, r, "cron.update", args, flash)
	}
}

// CronLogData is what the cron log page shows.
type CronLogData struct {
	Vhost ops.VhostView
	Job   ops.CronJobView
	Lines []string
	// Cursor is where following the log picks up.
	Cursor string
}

func (s *Server) cronLogPage(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var d CronLogData
	if err := s.agentCall(r, "vhost.get", ops.VhostIDArgs{VhostID: ref.VhostID}, &d.Vhost); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return
	}
	if d.Job, ok = s.cronJob(w, r, ref); !ok {
		return
	}
	var log ops.CronLogView
	if err := s.agentCall(r, "cron.log", ref, &log); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	d.Lines, d.Cursor = log.Lines, log.Cursor
	s.render(w, r, http.StatusOK, "cron_log.html", Page{Title: "Cron log · " + d.Vhost.Primary, Data: d})
}
