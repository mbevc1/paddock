package web

import (
	"net/http"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/state"
)

func (s *Server) backupRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/backups", Perm: PermBackups, Handler: s.backupsPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/backups", Perm: PermBackups, Handler: s.changeBackups})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/backups/plans/new", Perm: PermBackups, Handler: s.newPlanPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/backups/plans", Perm: PermBackups, Handler: s.savePlan})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/backups/plans/{name}", Perm: PermBackups, Handler: s.editPlanPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/backups/plans/{name}", Perm: PermBackups, Handler: s.savePlan})
}

// BackupsData is what the backups page shows. FreePct is -1 when the location's filesystem
// could not be read; LowSpace says it has less free than the floor. Failing counts the items
// whose newest backup failed.
type BackupsData struct {
	Status   ops.BackupStatusView
	Plans    []PlanRow
	Enabled  int
	FreePct  int
	LowSpace bool
	Failing  int
}

// PlanRow is a plan with what it covers and backs up, in words.
type PlanRow struct {
	ops.BackupPlanView
	Covers   string
	Contents string
}

func planRow(p ops.BackupPlanView) PlanRow {
	row := PlanRow{BackupPlanView: p, Covers: "all vhosts"}
	switch {
	case !p.Files && !p.Databases:
		row.Covers = "no vhosts"
	case len(p.Owners) > 0:
		row.Covers = "owners " + strings.Join(p.Owners, ", ")
	case len(p.Vhosts) > 0:
		row.Covers = "vhosts " + strings.Join(p.Vhosts, ", ")
	}
	var what []string
	if p.Files {
		what = append(what, "files")
	}
	if p.Databases {
		what = append(what, "databases")
	}
	if p.Server {
		what = append(what, "the server")
	}
	row.Contents = strings.Join(what, ", ")
	return row
}

func backupsData(st ops.BackupStatusView) BackupsData {
	d := BackupsData{Status: st, FreePct: -1}
	for _, p := range st.Plans {
		d.Plans = append(d.Plans, planRow(p))
		if p.Enabled {
			d.Enabled++
		}
	}
	if st.Size > 0 {
		d.FreePct = int(float64(st.Avail) * 100 / float64(st.Size))
		d.LowSpace = d.FreePct < st.FloorPct
	}
	for _, it := range st.Items {
		if it.Last != nil && it.Last.Result == state.BackupFailed {
			d.Failing++
		}
	}
	return d
}

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	var st ops.BackupStatusView
	if !s.adminRead(w, r, "backup.status", struct{}{}, &st) {
		return
	}
	s.render(w, r, http.StatusOK, "backups.html", Page{Title: "Backups", Data: backupsData(st), Error: queryMessage(r, "error")})
}

func (s *Server) changeBackups(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/backups"
	switch r.PostFormValue("action") {
	case "run":
		s.adminJob(w, r, "backup.run", ops.BackupRunArgs{VhostID: r.PostFormValue("item")}, back)
	case "run-plan":
		s.adminJob(w, r, "backup.plan.run", ops.BackupPlanNameArgs{Name: r.PostFormValue("plan")}, back)
	case "remove":
		if err := s.adminCall(r, "backup.plan.remove", ops.BackupPlanNameArgs{Name: r.PostFormValue("plan")}, nil); err != nil {
			s.agentFailed(w, r, back, err)
			return
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
	case "enable", "disable":
		args := ops.BackupPlanSetArgs{Name: r.PostFormValue("plan"), Enabled: r.PostFormValue("action") == "enable"}
		if err := s.adminCall(r, "backup.plan.set", args, nil); err != nil {
			s.agentFailed(w, r, back, err)
			return
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
	case "location":
		s.setLocation(w, r)
	default:
		redirectError(w, r, back, "Unknown action.")
	}
}
