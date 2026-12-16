package web

import (
	"net/http"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func (s *Server) settingsRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/settings", Perm: PermSettings, Handler: s.settingsPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/settings/tempdomain", Perm: PermSettings, Handler: s.setTempDomain})
}

// SettingsData is what the server settings page shows: the temporary domain, empty when none
// is set, and the sites on a temporary name, which keep it from changing.
type SettingsData struct {
	TempDomain string
	TempSites  []ops.VhostView
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	var d SettingsData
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
