package web

import (
	"fmt"
	"net/http"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func (s *Server) databaseRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/database", Perm: PermDatabase, Handler: s.databasePage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/database", Perm: PermDatabase, Handler: s.changeDatabase})
}

func (s *Server) changeDatabase(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/database"
	switch r.PostFormValue("action") {
	case "restart":
		s.adminJob(w, r, "db.server.restart", struct{}{}, back)
	case "upgrade":
		s.adminJob(w, r, "db.server.upgrade", struct{}{}, back)
	default:
		redirectError(w, r, back, "Unknown action.")
	}
}

// DatabaseData is what the database server page shows. QueriesPerSec is the average since
// MariaDB started; LogOK is false when the agent could not read the journal.
type DatabaseData struct {
	Status        ops.DBServerStatus
	QueriesPerSec float64
	Log           []string
	LogOK         bool
}

func (s *Server) databasePage(w http.ResponseWriter, r *http.Request) {
	var d DatabaseData
	if !s.adminRead(w, r, "db.server.status", struct{}{}, &d.Status) {
		return
	}
	if d.Status.UptimeSeconds > 0 {
		d.QueriesPerSec = float64(d.Status.Queries) / float64(d.Status.UptimeSeconds)
	}
	var log ops.DBServerLog
	if err := s.adminCall(r, "db.server.log", struct{}{}, &log); err == nil {
		d.Log, d.LogOK = log.Lines, true
	}
	s.render(w, r, http.StatusOK, "database.html", Page{Title: "Database server", Data: d, Error: r.URL.Query().Get("error")})
}

// duration formats seconds as the two largest of days, hours and minutes, such as "3 d 4 h".
func duration(secs int64) string {
	d, h, m := secs/86400, secs%86400/3600, secs%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%d d %d h", d, h)
	case h > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case m > 0:
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d s", secs)
}
