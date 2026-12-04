package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

// Plan scopes on the plan form.
const (
	scopeAll    = "all"
	scopeOwners = "owners"
	scopeVhosts = "vhosts"
)

// PlanFormData is the backup plan form. Edit says it changes Plan.Name rather than adding
// a plan; Scope is scopeAll, scopeOwners or scopeVhosts, and Owners and Vhosts are the
// choices it offers.
type PlanFormData struct {
	Edit     bool
	Plan     ops.BackupPlanArgs
	Scope    string
	Schedule CronForm
	Owners   []ops.OwnerView
	Vhosts   []ops.VhostView
}

var newPlan = ops.BackupPlanArgs{Schedule: "daily at 03:00", Keep: 7, Files: true, Databases: true, Enabled: true}

func planScope(p ops.BackupPlanArgs) string {
	switch {
	case len(p.Owners) > 0:
		return scopeOwners
	case len(p.Vhosts) > 0:
		return scopeVhosts
	}
	return scopeAll
}

// planForm fills the form for p, with the owners and vhosts to choose from.
func (s *Server) planForm(w http.ResponseWriter, r *http.Request, edit bool, p ops.BackupPlanArgs) (PlanFormData, bool) {
	d := PlanFormData{Edit: edit, Plan: p, Scope: planScope(p), Schedule: scheduleForm(newCronForm, p.Schedule)}
	if !s.adminRead(w, r, "owner.list", struct{}{}, &d.Owners) {
		return d, false
	}
	if !s.adminRead(w, r, "vhost.list", ops.VhostListArgs{}, &d.Vhosts) {
		return d, false
	}
	return d, true
}

func (s *Server) renderPlanForm(w http.ResponseWriter, r *http.Request, d PlanFormData, msg string) {
	title := "New backup plan"
	if d.Edit {
		title = "Edit backup plan"
	}
	s.render(w, r, http.StatusOK, "backup_plan.html", Page{Title: title, Data: d, Error: msg})
}

func (s *Server) newPlanPage(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.planForm(w, r, false, newPlan); ok {
		s.renderPlanForm(w, r, d, r.URL.Query().Get("error"))
	}
}

// findPlan returns the plan named in the path, or answers 404.
func (s *Server) findPlan(w http.ResponseWriter, r *http.Request, name string) (ops.BackupPlanView, bool) {
	var plans []ops.BackupPlanView
	if !s.adminRead(w, r, "backup.plans", struct{}{}, &plans) {
		return ops.BackupPlanView{}, false
	}
	i := slices.IndexFunc(plans, func(p ops.BackupPlanView) bool { return p.Name == name })
	if i < 0 {
		s.render(w, r, http.StatusNotFound, "error.html", Page{Title: "Not found", Error: "Not found."})
		return ops.BackupPlanView{}, false
	}
	return plans[i], true
}

func (s *Server) editPlanPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.findPlan(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	if d, ok := s.planForm(w, r, true, p.BackupPlanArgs); ok {
		s.renderPlanForm(w, r, d, r.URL.Query().Get("error"))
	}
}

// planFromForm reads the plan form; a scope of owners or vhosts with none ticked is an error,
// since the agent would read it as every vhost.
func planFromForm(r *http.Request, name string) (ops.BackupPlanArgs, string) {
	p := ops.BackupPlanArgs{Name: name, Schedule: cronSchedule(r), Files: r.PostFormValue("files") != "",
		Databases: r.PostFormValue("databases") != "", Server: r.PostFormValue("server") != "",
		Enabled: r.PostFormValue("enabled") != ""}
	keep, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("keep")))
	if err != nil {
		return p, "Keep must be a number."
	}
	p.Keep = keep
	switch r.PostFormValue("scope") {
	case scopeOwners:
		if p.Owners = r.PostForm["owners"]; len(p.Owners) == 0 {
			return p, "Tick at least one owner, or choose all vhosts."
		}
	case scopeVhosts:
		if p.Vhosts = r.PostForm["vhosts"]; len(p.Vhosts) == 0 {
			return p, "Tick at least one vhost, or choose all vhosts."
		}
	}
	return p, ""
}

func (s *Server) savePlan(w http.ResponseWriter, r *http.Request) {
	edit := r.PathValue("name") != ""
	name, op := strings.TrimSpace(r.PostFormValue("name")), "backup.plan.add"
	if edit {
		name, op = r.PathValue("name"), "backup.plan.edit"
	}
	p, msg := planFromForm(r, name)
	if msg == "" {
		err := s.adminCall(r, op, p, nil)
		if err == nil {
			http.Redirect(w, r, "/admin/backups", http.StatusSeeOther)
			return
		}
		if e := api.AsError(err); e == nil || adminWindowClosed(err) || e.Code == api.CodeInternal {
			back := "/admin/backups/plans/new"
			if edit {
				back = "/admin/backups/plans/" + url.PathEscape(name)
			}
			s.agentFailed(w, r, back, err)
			return
		}
		msg = agentMessage(err)
	}
	// The form shows again with what was entered and why the agent refused it.
	if d, ok := s.planForm(w, r, edit, p); ok {
		d.Scope = r.PostFormValue("scope")
		s.renderPlanForm(w, r, d, msg)
	}
}

// setLocation saves the location and floor; the location goes to the agent only when it
// changed, since checking it writes a test file there.
func (s *Server) setLocation(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/backups"
	floor, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("floor")))
	if err != nil {
		redirectError(w, r, back, "The floor must be a whole number of percent.")
		return
	}
	args := ops.BackupLocationArgs{FloorPct: &floor}
	if loc := strings.TrimSpace(r.PostFormValue("location")); loc != r.PostFormValue("was") {
		args.Path = loc
	}
	if err := s.adminCall(r, "backup.location", args, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}
