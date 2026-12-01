package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

// dnsTimeout bounds the DNS check on the phpMyAdmin page.
const dnsTimeout = 3 * time.Second

func (s *Server) pmaRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/phpmyadmin", Perm: PermPMA, Handler: s.pmaPage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/phpmyadmin", Perm: PermPMA, Handler: s.changePMA})
}

// DNS check results for the phpMyAdmin hostname.
const (
	DNSHere      = "here"
	DNSElsewhere = "elsewhere"
	DNSMissing   = "missing"
	DNSUnknown   = "unknown"
)

// DNSCheck compares the addresses of the phpMyAdmin hostname with the panel's, which name
// this server.
type DNSCheck struct {
	State     string
	Addresses []string
	Panel     []string
}

// PMAPageData is what the phpMyAdmin page shows. Hostname is the site's hostname, or the
// suggested one before it has any.
type PMAPageData struct {
	View      ops.PMAView
	Hostname  string
	PanelHost string
	DNS       DNSCheck
	CertLabel string
	CertClass string
}

func (s *Server) lookupHost(ctx context.Context, host string) ([]string, error) {
	if s.resolve != nil {
		return s.resolve(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func (s *Server) checkDNS(ctx context.Context, hostname string) DNSCheck {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	var d DNSCheck
	panel, panelErr := s.lookupHost(ctx, s.cfg.Hostname)
	d.Panel = panel
	addrs, err := s.lookupHost(ctx, hostname)
	if err != nil {
		d.State = DNSMissing
		if !notFound(err) {
			d.State = DNSUnknown
		}
		return d
	}
	d.Addresses = addrs
	if panelErr != nil {
		d.State = DNSUnknown
		return d
	}
	d.State = DNSElsewhere
	for _, a := range addrs {
		if slices.Contains(d.Panel, a) {
			d.State = DNSHere
		}
	}
	return d
}

func (s *Server) pmaPage(w http.ResponseWriter, r *http.Request) {
	d := PMAPageData{PanelHost: s.cfg.Hostname}
	if !s.adminRead(w, r, "pma.status", struct{}{}, &d.View) {
		return
	}
	d.Hostname = d.View.Hostname
	if d.Hostname == "" {
		d.Hostname = "db." + s.cfg.Hostname
	}
	d.DNS = s.checkDNS(r.Context(), d.Hostname)
	if d.View.Cert != nil {
		d.CertLabel, d.CertClass, _ = certPill(*d.View.Cert, s.now())
	}
	s.render(w, r, http.StatusOK, "pma.html", Page{Title: "phpMyAdmin", Data: d})
}

func (s *Server) changePMA(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/phpmyadmin"
	switch r.PostFormValue("action") {
	case "check":
		if err := s.adminCall(r, "pma.check", struct{}{}, nil); err != nil {
			s.agentFailed(w, r, back, err)
			return
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
	case "enable":
		s.adminJob(w, r, "pma.enable", ops.PMAEnableArgs{Hostname: r.PostFormValue("hostname"), PanelHost: s.cfg.Hostname}, back)
	case "disable":
		s.adminJob(w, r, "pma.disable", struct{}{}, back)
	case "update":
		s.adminJob(w, r, "pma.update", struct{}{}, back)
	case "rollback":
		s.adminJob(w, r, "pma.rollback", struct{}{}, back)
	default:
		redirectError(w, r, back, "Unknown action.")
	}
}
