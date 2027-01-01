package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

const (
	tabOverview  = "overview"
	tabPHP       = "php"
	tabDatabases = "databases"
	tabFiles     = "files"
	tabMail      = "mail"
	tabBackups   = "backups"
	tabLogs      = "logs"
)

var vhostTabLabels = map[string]string{
	tabOverview: "Overview", tabPHP: "PHP", tabDatabases: "Databases", tabFiles: "Files",
	tabMail: "Mail", tabBackups: "Backups", tabLogs: "Logs",
}

// vhostActionTabs maps what follows /vhosts/{id}/ in a route to the tab holding its form.
var vhostActionTabs = map[string]string{
	"aliases": tabOverview, "redirect": tabOverview, "tempname": tabOverview, "cert": tabOverview,
	"https-redirect": tabOverview, "disable": tabOverview, "enable": tabOverview, "delete": tabOverview,
	"php": tabPHP, "library": tabPHP, "cron": tabPHP,
	"databases": tabDatabases, "dbpassword": tabDatabases, "dbusers": tabDatabases, "dumps": tabDatabases, "phpmyadmin": tabDatabases,
	"files": tabFiles, "storage": tabFiles, "access": tabFiles, "keys": tabFiles,
	"mail":    tabMail,
	"backups": tabBackups,
	// A log that cannot be read would fail again on its own tab.
	"logs": tabOverview,
}

// VhostTab is one tab of a vhost's page.
type VhostTab struct{ Name, Label, Href string }

// vhostTabs lists the tabs a vhost has something to show on.
func vhostTabs(v ops.VhostView) []VhostTab {
	names := []string{tabOverview, tabPHP, tabDatabases, tabFiles, tabMail, tabBackups, tabLogs}
	if v.Redirect != nil {
		names = []string{tabOverview, tabFiles}
		if v.Storage {
			names = append(names, tabBackups)
		}
	}
	tabs := make([]VhostTab, 0, len(names))
	for _, n := range names {
		tabs = append(tabs, VhostTab{Name: n, Label: vhostTabLabels[n], Href: vhostTabPath(v.ID, n)})
	}
	return tabs
}

// openVhostTab returns the named tab when the vhost has it, else the overview.
func openVhostTab(v ops.VhostView, name string) string {
	for _, t := range vhostTabs(v) {
		if t.Name == name {
			return name
		}
	}
	return tabOverview
}

func vhostTabPath(id, tab string) string {
	base := "/vhosts/" + url.PathEscape(id)
	switch tab {
	case "", tabOverview:
		return base
	case tabLogs:
		return base + "/logs"
	}
	return base + "?tab=" + tab
}

// vhostActionTab returns the tab that holds the form of a request below /vhosts/{id}/.
func vhostActionTab(r *http.Request) string {
	_, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/vhosts/"), "/")
	action, _, _ := strings.Cut(rest, "/")
	return vhostActionTabs[action]
}

// vhostPath is where a request below /vhosts/{id}/ returns to: the tab it came from.
func vhostPath(r *http.Request) string { return vhostTabPath(r.PathValue("id"), vhostActionTab(r)) }
