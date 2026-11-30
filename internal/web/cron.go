package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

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

// setCronEnabled pauses or resumes a job, keeping its schedule, script and arguments.
func (s *Server) setCronEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref, ok := cronRef(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		var jobs []ops.CronJobView
		if err := s.agentCall(r, "cron.list", ops.VhostIDArgs{VhostID: ref.VhostID}, &jobs); err != nil {
			s.agentFailed(w, r, vhostPath(r), err)
			return
		}
		for _, j := range jobs {
			if j.ID == ref.JobID {
				args := ops.CronJobArgs{VhostID: ref.VhostID, JobID: j.ID, Schedule: j.Schedule, Script: j.Script, Args: j.Args, Enabled: enabled}
				flash := "Cron job paused."
				if enabled {
					flash = "Cron job resumed."
				}
				s.simpleAction(w, r, "cron.update", args, flash)
				return
			}
		}
		http.NotFound(w, r)
	}
}

// CronLogData is what the cron log page shows.
type CronLogData struct {
	Vhost ops.VhostView
	Job   ops.CronJobView
	Lines []string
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
	var jobs []ops.CronJobView
	if err := s.agentCall(r, "cron.list", ops.VhostIDArgs{VhostID: ref.VhostID}, &jobs); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	for _, j := range jobs {
		if j.ID == ref.JobID {
			d.Job = j
		}
	}
	var log ops.CronLogView
	if err := s.agentCall(r, "cron.log", ref, &log); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	d.Lines = log.Lines
	s.render(w, r, http.StatusOK, "cron_log.html", Page{Title: "Cron log · " + d.Vhost.Primary, Data: d})
}
