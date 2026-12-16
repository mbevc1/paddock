package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/validate"
)

func (s *Server) settingsRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/settings", Perm: PermSettings, Handler: s.settingsPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/settings/tempdomain", Perm: PermSettings, Handler: s.setTempDomain})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/settings/logs", Perm: PermSettings, Handler: s.setLogRotation})
}

// SettingsData is what the server settings page shows: the temporary domain, empty when none
// is set, the sites on a temporary name, which keep it from changing, and how site logs rotate.
type SettingsData struct {
	TempDomain  string
	TempSites   []ops.VhostView
	LogRotation ops.LogRotationView
	// MaxKeepDays and MaxRotateMB bound the log rotation fields.
	MaxKeepDays, MaxRotateMB int
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	d := SettingsData{MaxKeepDays: validate.MaxLogKeepDays, MaxRotateMB: validate.MaxLogRotateMB}
	if !s.adminRead(w, r, "logrotation.get", struct{}{}, &d.LogRotation) {
		return
	}
	var temp ops.TempDomainView
	if !s.adminRead(w, r, "tempdomain.get", struct{}{}, &temp) {
		return
	}
	d.TempDomain = temp.Domain
	var vhosts []ops.VhostView
	if !s.adminRead(w, r, "vhost.list", ops.VhostListArgs{}, &vhosts) {
		return
	}
	for _, v := range vhosts {
		if v.TempName != "" {
			d.TempSites = append(d.TempSites, v)
		}
	}
	s.render(w, r, http.StatusOK, "settings.html", Page{Title: "Settings", Data: d})
}

func (s *Server) setTempDomain(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/settings"
	domain := strings.TrimSpace(r.PostFormValue("domain"))
	if r.PostFormValue("action") == "clear" {
		domain = ""
	}
	if err := s.adminCall(r, "tempdomain.set", ops.TempDomainArgs{Domain: domain}, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	if domain == "" {
		redirectFlash(w, r, back, "Temporary names are off.")
		return
	}
	redirectFlash(w, r, back, "Temporary names now use "+strings.ToLower(domain)+".")
}

func (s *Server) setLogRotation(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/settings"
	keep, kerr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("keep_days")))
	size, serr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("rotate_mb")))
	if kerr != nil || serr != nil {
		redirectError(w, r, back, "Give the days to keep site logs and the size to rotate them at as whole numbers.")
		return
	}
	if err := s.adminCall(r, "logrotation.set", ops.LogRotationView{KeepDays: keep, RotateMB: size}, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	redirectFlash(w, r, back, fmt.Sprintf("Site logs are now kept for %d days and rotated at %d MB.", keep, size))
}
