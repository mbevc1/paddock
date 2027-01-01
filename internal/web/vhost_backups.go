package web

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func (s *Server) vhostBackupRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/backups/{backup}", Perm: PermVhosts, Handler: s.backupRestorePage})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/backups/{backup}/restore", Perm: PermVhosts, StepUp: true, Handler: s.restoreBackup})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/backups/{backup}/download", Perm: PermVhosts, StepUp: true, Handler: s.downloadBackup})
}

// BackupRestoreData is the restore page of one backup. Databases are the ones it holds dumps
// of that the vhost still has; Missing are the ones it no longer has.
type BackupRestoreData struct {
	Vhost     ops.VhostDetail
	Backup    ops.VhostBackupView
	Databases []string
	Missing   []string
}

func backupPath(r *http.Request) string {
	return vhostTabPath(r.PathValue("id"), tabOverview) + "/backups/" + url.PathEscape(r.PathValue("backup"))
}

func (s *Server) backupRestorePage(w http.ResponseWriter, r *http.Request) {
	var d BackupRestoreData
	if err := s.agentCall(r, "vhost.get", ops.VhostIDArgs{VhostID: r.PathValue("id")}, &d.Vhost); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return
	}
	var backups ops.VhostBackupsView
	if err := s.agentCall(r, "backup.vhost", ops.VhostIDArgs{VhostID: d.Vhost.ID}, &backups); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	i := slices.IndexFunc(backups.Backups, func(b ops.VhostBackupView) bool { return b.Name == r.PathValue("backup") })
	if i < 0 {
		s.render(w, r, http.StatusNotFound, "error.html", Page{Title: "Not found", Error: "Not found."})
		return
	}
	d.Backup = backups.Backups[i]
	for _, db := range d.Backup.Databases {
		if slices.Contains(d.Vhost.Databases, db) {
			d.Databases = append(d.Databases, db)
		} else {
			d.Missing = append(d.Missing, db)
		}
	}
	s.render(w, r, http.StatusOK, "backup_restore.html", Page{Title: "Restore " + d.Backup.Name, Data: d})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	args := ops.BackupRestoreArgs{VhostID: r.PathValue("id"), Backup: r.PathValue("backup")}
	if r.PostFormValue("what") == "database" {
		args.Database = r.PostFormValue("database")
	} else {
		args.Files = r.PostFormValue("files")
	}
	s.startJob(w, r, "backup.restore", args, backupPath(r), vhostPath(r))
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	s.startJob(w, r, "backup.download", ops.BackupDownloadArgs{VhostID: r.PathValue("id"), Backup: r.PathValue("backup")}, backupPath(r), vhostTabPath(r.PathValue("id"), tabFiles))
}
