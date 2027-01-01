package web

import (
	"cmp"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
	"github.com/mbevc1/paddock/internal/web/store"
	"golang.org/x/net/idna"
)

var jobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *Server) ownerRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/dashboard", Perm: PermSelf, Handler: s.dashboard})
	rt.Handle(Route{Method: "GET", Pattern: "/jobs/{id}", Perm: PermSelf, Handler: s.jobPage})

	rt.Handle(Route{Method: "GET", Pattern: "/vhosts", Perm: PermVhosts, Handler: s.vhostsPage})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/new", Perm: PermAccount, Handler: s.newVhostPage})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts", Perm: PermAccount, Handler: s.createVhost})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/phpmyadmin", Perm: PermDatabases, Handler: s.openPMA})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}", Perm: PermVhosts, Handler: s.vhostPage})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/logs", Perm: PermVhosts, Handler: s.vhostLogsPage})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/logs/stream", Perm: PermVhosts, Handler: s.vhostLogStream})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/files/extract", Perm: PermVhosts, StepUp: true, Handler: s.extractArchive})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/files/export", Perm: PermVhosts, Handler: s.exportSite})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/files/download", Perm: PermVhosts, StepUp: true, Handler: s.downloadArchive})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/files/delete", Perm: PermVhosts, StepUp: true, Handler: s.deleteArchive})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron", Perm: PermVhosts, Handler: s.createCron})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron/{job}/run", Perm: PermVhosts, Handler: s.runCron})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron/{job}/pause", Perm: PermVhosts, Handler: s.setCronEnabled(false)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron/{job}/resume", Perm: PermVhosts, Handler: s.setCronEnabled(true)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron/{job}/delete", Perm: PermVhosts, Handler: s.deleteCron})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/cron/{job}/log", Perm: PermVhosts, Handler: s.cronLogPage})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/cron/{job}/log/stream", Perm: PermVhosts, Handler: s.cronLogStream})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/cron/{job}/edit", Perm: PermVhosts, Handler: s.cronEditPage})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cron/{job}", Perm: PermVhosts, Handler: s.updateCron})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/aliases", Perm: PermVhosts, Handler: s.updateAliases})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/php", Perm: PermVhosts, Handler: s.switchPHP})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/php/settings", Perm: PermVhosts, Handler: s.setPHPSettings})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/library", Perm: PermAccount, Handler: s.setVhostLibrary})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/redirect", Perm: PermVhosts, Handler: s.setRedirect})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/tempname/on", Perm: PermAccount, Handler: s.setTempName(true)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/tempname/off", Perm: PermAccount, Handler: s.setTempName(false)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/storage/on", Perm: PermAccount, Handler: s.setStorage(true)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/storage/off", Perm: PermAccount, StepUp: true, Handler: s.setStorage(false)})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/https-redirect", Perm: PermVhosts, Handler: s.setHTTPSRedirect})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/mail", Perm: PermSettings, Handler: s.setVhostMail})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/mail/direct", Perm: PermSettings, Handler: s.setVhostDirectMail})
	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/mail", Perm: PermVhosts, Handler: s.mailLogPage})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/delete", Perm: PermAccount, StepUp: true, Handler: s.deleteVhost})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/disable", Perm: PermVhosts, Handler: s.disableVhost})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/enable", Perm: PermVhosts, Handler: s.enableVhost})

	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/databases", Perm: PermDatabases, Handler: s.createDatabase})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/databases/{suffix}/delete", Perm: PermDatabases, StepUp: true, Handler: s.deleteDatabase})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/databases/{suffix}/export", Perm: PermDatabases, Handler: s.exportDatabase})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/databases/import", Perm: PermDatabases, StepUp: true, Handler: s.importDatabase})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dumps/download", Perm: PermDatabases, StepUp: true, Handler: s.downloadDump})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dumps/delete", Perm: PermDatabases, StepUp: true, Handler: s.deleteDump})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dbusers", Perm: PermDatabases, Handler: s.createDBUser})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dbusers/{suffix}/delete", Perm: PermDatabases, StepUp: true, Handler: s.deleteDBUser})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dbusers/{suffix}/password", Perm: PermDatabases, StepUp: true, Handler: s.resetDBPassword})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dbusers/{suffix}/remote", Perm: PermDatabase, Handler: s.setDBUserRemote})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/dbpassword", Perm: PermDatabases, StepUp: true, Handler: s.resetDBPassword})

	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/access", Perm: PermAccount, StepUp: true, Secret: true, Handler: s.createAccess})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/access/delete", Perm: PermAccount, StepUp: true, Handler: s.deleteAccess})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/access/password", Perm: PermAccount, StepUp: true, Secret: true, Handler: s.setAccessPassword})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/keys", Perm: PermAccess, StepUp: true, Handler: s.addKey})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/keys/remove", Perm: PermAccess, StepUp: true, Handler: s.removeKey})

	rt.Handle(Route{Method: "GET", Pattern: "/vhosts/{id}/cert", Perm: PermCerts, Handler: s.certPage})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cert", Perm: PermCerts, Handler: s.uploadCert})
	rt.Handle(Route{Method: "POST", Pattern: "/vhosts/{id}/cert/acme", Perm: PermCerts, Handler: s.useACME})
}

// agentFailed answers an agent error: not_found becomes a 404, so other owners' IDs look like
// missing ones; anything else goes back to the form with the agent's message.
func (s *Server) agentFailed(w http.ResponseWriter, r *http.Request, back string, err error) {
	e := api.AsError(err)
	switch {
	case e != nil && e.Code == api.CodeNotFound:
		s.render(w, r, http.StatusNotFound, "error.html", Page{Title: "Not found", Error: "Not found."})
	// Admin pages' forms carry a code field; most forms on an owner's pages do not, so an
	// admin working there gets the unlock form, which returns to the page.
	case e != nil && e.Code == api.CodeTOTPRequired && identityFrom(r).Admin() && !strings.HasPrefix(r.URL.Path, "/admin/"):
		s.render(w, r, http.StatusOK, "admin_unlock.html", Page{Title: "Confirm admin access", Data: safeNext(back)})
	case e != nil && (e.Code == api.CodeTOTPRequired || e.Code == api.CodeTOTPInvalid):
		redirectError(w, r, back, "Enter a current code from your authenticator to confirm admin actions.")
	case e == nil:
		s.serverError(w, r, err)
	default:
		redirectError(w, r, back, agentMessage(err))
	}
}

func redirectError(w http.ResponseWriter, r *http.Request, path, msg string) {
	http.Redirect(w, r, withMessage(safeNext(path), "error", msg), http.StatusSeeOther) // #nosec G710 -- safeNext keeps the target a local path.
}

// startJob runs a long agent operation and shows its progress page.
func (s *Server) startJob(w http.ResponseWriter, r *http.Request, op string, args any, back, next string) {
	var job api.JobResult
	if err := s.agentCall(r, op, args, &job); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	http.Redirect(w, r, "/jobs/"+job.JobID+"?next="+url.QueryEscape(safeNext(next)), http.StatusSeeOther)
}

// JobData is what the job page shows.
type JobData struct {
	ID   string
	Next string
	Job  agent.JobView
	Done bool
	// Keep holds the page when the job succeeds, for a password shown on it.
	Keep   bool
	Secret *OneTimePassword
	// Polled marks the page's own refresh, which also updates the heading of a kept page.
	Polled bool
}

// jobData reads job id; on failure it has answered the request.
func (s *Server) jobData(w http.ResponseWriter, r *http.Request, id, next string) (JobData, bool) {
	if !jobIDPattern.MatchString(id) {
		http.NotFound(w, r)
		return JobData{}, false
	}
	var v agent.JobView
	if err := s.agentCall(r, "job.get", map[string]string{"job_id": id}, &v); err != nil {
		s.agentFailed(w, r, next, err)
		return JobData{}, false
	}
	return JobData{ID: id, Next: next, Job: v, Done: v.Status == state.JobSucceeded || v.Status == state.JobFailed}, true
}

func (s *Server) jobPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.jobData(w, r, r.PathValue("id"), safeNext(r.URL.Query().Get("next")))
	if !ok {
		return
	}
	d.Keep = r.URL.Query().Get("keep") == "1"
	d.Polled = r.Header.Get("HX-Request") == "true"
	if d.Job.Status == state.JobSucceeded && !d.Keep {
		// A job that finished before its page first loaded goes straight back, as one the
		// page's poll sees finish does.
		if r.Header.Get("HX-Request") != "true" {
			redirectFlash(w, r, d.Next, "Done.")
			return
		}
		w.Header().Set("HX-Redirect", withFlash(d.Next, "Done."))
	}
	s.render(w, r, http.StatusOK, "job.html", Page{Title: "Working", Data: d})
}

// DashboardData is what the dashboard shows.
type DashboardData struct {
	Vhosts    []ops.VhostView
	Usage     *ops.OwnerUsage
	Owner     *ops.OwnerView
	AdminHome bool
	Admin     *AdminOverview
	Counts    OwnerOverview
	// Site is the one vhost of an owner limited to one, shown in place of the vhost counts.
	Site *ops.VhostView
	// CanAdd says the owner is below their vhost limit, or the limit could not be read.
	CanAdd bool
}

// AdminOverview is the admin's dashboard: counts that link to the pages with the detail.
// Owners, health, the MariaDB check, phpMyAdmin and the disks are admin operations, so they
// show only while the admin window is open; Locked says it is not.
type AdminOverview struct {
	// Version is this Paddock's; AgentDown says the agent did not answer, so nothing else is set.
	Version string
	// BuildTitle is the hover text of the version.
	BuildTitle string
	AgentDown  bool
	Locked     bool
	// Vhosts counts every vhost, split by status into Active, Suspended and Other.
	Vhosts, Active, Suspended, Other int
	Owners, Admins                   int
	PHPVersions                      []string
	// DBServer is empty when the agent could not read it.
	DBServer ops.DBServerView
	// Mail is nil when the agent could not report the mail gateway.
	Mail            *MailTile
	DBUpgradeNeeded bool
	// PMA is phpMyAdmin's state, nil while the window is closed or when it could not be read.
	PMA *ops.PMAView
	// HealthOK says Problems and CertProblems were counted, as the status page counts them.
	HealthOK               bool
	Problems, CertProblems int
	// BackupsOK says BackupsFailed and Unplanned were counted from backup.summary: items whose
	// last backup failed, and items no enabled plan covers.
	BackupsOK                bool
	BackupsFailed, Unplanned int
	// Disks are the disks holding vhost files, databases and backups; DiskClass marks the fullest.
	Disks     []DiskRow
	DiskClass string
	// Load is the server's load and memory; nil when they could not be read.
	Load *LoadTile
}

// DiskRow is one disk on the admin dashboard: what it holds, its space, how full it is and
// the class that marks it, "warn" from meterWarnPct and "alert" from meterAlertPct.
type DiskRow struct {
	Label       string
	Avail, Size uint64
	Percent     int
	Class       string
}

const (
	meterWarnPct  = 80
	meterAlertPct = 90
)

func meterClass(pct, warn, alert int) string {
	switch {
	case pct >= alert:
		return "alert"
	case pct >= warn:
		return "warn"
	}
	return ""
}

func worse(a, b string) string {
	if a == "alert" || b == "" {
		return a
	}
	if b == "alert" || a == "" {
		return b
	}
	return a
}

// LoadTile is the server's load and memory on the admin dashboard. LoadPercent is the 5-minute
// load average as a share of the CPUs, amber from one per CPU and red from two; MemPercent is
// the memory in use, colored like a disk.
type LoadTile struct {
	ops.LoadView
	LoadPercent, LoadWidth int
	MemPercent             int
	LoadClass, MemClass    string
	Class                  string
}

func loadTile(v ops.LoadView) *LoadTile {
	t := &LoadTile{LoadView: v}
	if v.CPUs > 0 {
		t.LoadPercent = int(v.Load[1] / float64(v.CPUs) * 100)
	}
	t.LoadWidth = min(t.LoadPercent, 100)
	t.MemPercent = ops.DiskView{Avail: v.MemAvailable, Size: v.MemTotal}.UsedPercent()
	t.LoadClass = meterClass(t.LoadPercent, 100, 200)
	t.MemClass = meterClass(t.MemPercent, meterWarnPct, meterAlertPct)
	t.Class = worse(t.LoadClass, t.MemClass)
	return t
}

// diskRows labels each disk by what it holds and returns the class of the fullest.
func diskRows(disks []ops.DiskView) (rows []DiskRow, worst string) {
	for _, d := range disks {
		label := d.Contents()
		if label == "" {
			continue
		}
		row := DiskRow{Label: strings.ToUpper(label[:1]) + label[1:], Avail: d.Avail, Size: d.Size, Percent: d.UsedPercent()}
		row.Class = meterClass(row.Percent, meterWarnPct, meterAlertPct)
		worst = worse(worst, row.Class)
		rows = append(rows, row)
	}
	return rows, worst
}

// OwnerOverview is an owner's dashboard: their vhost counts and failed backups. BackupsOK says
// BackupsFailed was counted.
type OwnerOverview struct {
	Active, Suspended int
	BackupsOK         bool
	BackupsFailed     int
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	d := DashboardData{AdminHome: id.Admin() && id.Impersonating() == 0}
	if d.AdminHome {
		s.adminDashboard(w, r, d)
		return
	}
	if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &d.Vhosts); err != nil {
		s.agentFailed(w, r, "/security", err)
		return
	}
	// A collaborator sees only their granted vhosts, so the owner's limits and totals are not
	// theirs to see.
	if id.Collaborator() {
		if len(d.Vhosts) == 1 {
			d.Site = &d.Vhosts[0]
		}
	} else {
		var owner ops.OwnerView
		if err := s.agentCall(r, "owner.get", ops.OwnerIDArgs{OwnerID: id.OwnerID()}, &owner); err == nil {
			d.Owner = &owner
		}
		var usage ops.OwnerUsage
		if err := s.agentCall(r, "usage.get", ops.UsageArgs{OwnerID: id.OwnerID()}, &usage); err == nil {
			d.Usage = &usage
		}
		d.CanAdd = d.Owner == nil || len(d.Vhosts) < d.Owner.Limits.MaxVhosts
		if d.Owner != nil && d.Owner.Limits.MaxVhosts == 1 && len(d.Vhosts) == 1 {
			d.Site = &d.Vhosts[0]
		}
	}
	for _, v := range d.Vhosts {
		switch v.Status {
		case state.VhostActive:
			d.Counts.Active++
		case state.VhostSuspended:
			d.Counts.Suspended++
		}
	}
	if backups := s.backupSummary(r, 0); backups != nil {
		d.Counts.BackupsOK = true
		d.Counts.BackupsFailed, _ = backupProblems(backups)
	}
	s.render(w, r, http.StatusOK, "dashboard.html", Page{Title: "Dashboard", Data: d, Error: queryMessage(r, "error")})
}

// VhostsData is the vhosts list; Status is the status it is filtered by, or empty. AdminView
// is an admin not acting as an owner, who suspends and resumes rather than disables; Locked
// says the admin window is closed, so those actions are hidden.
type VhostsData struct {
	// Vhosts is the page of vhosts that match the filter.
	Vhosts []ops.VhostView
	// Query, Owner and Status are the filter as the form sends it.
	Query, Owner, Status string
	// Owners are the owner filter's choices and OwnerNames names owners, for an admin.
	Owners     []VhostOwner
	OwnerNames map[int64]string
	AdminView  bool
	Locked     bool
	// Backups holds each vhost's backup status by vhost ID; nil when it could not be read.
	Backups map[string]ops.BackupItemView
	// Certs holds each vhost's certificate by vhost ID; nil when they could not be read.
	Certs map[string]CertPill
	// Mail holds each site's mail counts by vhost ID; nil when they could not be read.
	Mail map[string]*mailgw.SiteSummary
	// DisabledOwners are the owners no one can act as, for an admin.
	DisabledOwners map[int64]bool
	Pager          Pager
	// Any reports whether the caller has vhosts at all, before the filter.
	Any bool
}

// VhostList is a table of vhosts: the vhosts list's and an owner page's. Owner adds the owner
// column, from OwnerNames; Admin and Locked choose the row actions, which return to Next.
type VhostList struct {
	Vhosts     []ops.VhostView
	Owner      bool
	OwnerNames map[int64]string
	Backups    map[string]ops.BackupItemView
	Certs      map[string]CertPill
	// Mail holds each site's mail counts by vhost ID; nil when they could not be read.
	Mail          map[string]*mailgw.SiteSummary
	Admin, Locked bool
	// DisabledOwners hides acting as those owners.
	DisabledOwners map[int64]bool
	Next, Empty    string
}

// BackupHover is a running backup's hover text; an empty Plan means it was started by hand.
type BackupHover struct {
	At       time.Time
	Plan     string
	Covering []string
}

// List is the page's vhosts as its table shows them.
func (d VhostsData) List() VhostList {
	empty := "No vhosts yet."
	if d.Pager.Filtered() {
		empty = "No vhosts match."
	}
	return VhostList{Vhosts: d.Vhosts, Owner: d.AdminView, OwnerNames: d.OwnerNames, Backups: d.Backups, Certs: d.Certs, Mail: d.Mail,
		Admin: d.AdminView, Locked: d.Locked, DisabledOwners: d.DisabledOwners, Next: d.Pager.URL(d.Pager.Page), Empty: empty}
}

// VhostOwner is one choice of a vhost table's owner filter.
type VhostOwner struct {
	Value, Label string
}

// ownerChoices lists the owners in ids by name, each shown as "owner N" while its name is
// unknown, and returns chosen when it names one of them, else "".
func ownerChoices(ids map[int64]bool, names map[int64]string, chosen string) ([]VhostOwner, string) {
	sorted := make([]int64, 0, len(ids))
	for oid := range ids {
		sorted = append(sorted, oid)
	}
	slices.SortFunc(sorted, func(a, b int64) int {
		return cmp.Or(cmp.Compare(strings.ToLower(names[a]), strings.ToLower(names[b])), cmp.Compare(a, b))
	})
	out := make([]VhostOwner, 0, len(sorted))
	for _, oid := range sorted {
		label := names[oid]
		if label == "" {
			label = "owner " + strconv.FormatInt(oid, 10)
		}
		out = append(out, VhostOwner{Value: strconv.FormatInt(oid, 10), Label: label})
	}
	if oid, err := strconv.ParseInt(chosen, 10, 64); err != nil || !ids[oid] {
		chosen = ""
	}
	return out, chosen
}

// vhostPageSize is how many vhosts one page of the list shows.
const vhostPageSize = 50

// vhostStatuses are the status filter's values; "other" covers creating, deleting and failed.
var vhostStatuses = map[string]func(ops.VhostView) bool{
	"active":    func(v ops.VhostView) bool { return v.Status == state.VhostActive },
	"suspended": func(v ops.VhostView) bool { return v.Status == state.VhostSuspended },
	"other": func(v ops.VhostView) bool {
		return v.Status != state.VhostActive && v.Status != state.VhostSuspended
	},
}

// textQuery is a search as the vhost tables match it: lowercased, and in IDNA ASCII form too
// when that differs, so a domain typed in Unicode finds its stored ASCII form.
type textQuery struct{ text, ascii string }

func newTextQuery(q string) textQuery {
	text := strings.ToLower(strings.TrimSpace(q))
	ascii, err := idna.ToASCII(text)
	if err != nil || ascii == text {
		ascii = ""
	}
	return textQuery{text: text, ascii: ascii}
}

// matches reports whether the text appears in any field, ignoring case; an empty text matches.
func (q textQuery) matches(fields ...string) bool {
	if q.text == "" {
		return true
	}
	for _, f := range fields {
		f = strings.ToLower(f)
		if strings.Contains(f, q.text) || (q.ascii != "" && strings.Contains(f, q.ascii)) {
			return true
		}
	}
	return false
}

// vhostMatches reports whether the search appears in the vhost's domains, ID, redirect target
// or owner name.
func vhostMatches(v ops.VhostView, owner string, q textQuery) bool {
	fields := append([]string{v.Primary, v.ID, owner}, v.Aliases...)
	if v.Redirect != nil {
		fields = append(fields, v.Redirect.URL)
	}
	return q.matches(fields...)
}

// backupSummary returns the backup status of the vhosts the caller sees, of one owner when an
// admin names one, by vhost ID; nil when it cannot be read, which the lists show as a dash.
func (s *Server) backupSummary(r *http.Request, owner int64) map[string]ops.BackupItemView {
	var items []ops.BackupItemView
	if err := s.agentCall(r, "backup.summary", ops.VhostListArgs{OwnerID: owner}, &items); err != nil {
		s.log.Warn("reading backup status failed", "owner", owner, "err", err)
		return nil
	}
	out := make(map[string]ops.BackupItemView, len(items))
	for _, it := range items {
		out[it.VhostID] = it
	}
	return out
}

func (s *Server) vhostsPage(w http.ResponseWriter, r *http.Request) {
	var list []ops.VhostView
	if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &list); err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return
	}
	id := identityFrom(r)
	q := r.URL.Query()
	d := VhostsData{AdminView: id.Admin() && id.Impersonating() == 0, Backups: s.backupSummary(r, 0), Certs: s.certSummary(r, 0), Mail: s.mailCounts(r, 0), Any: len(list) > 0,
		Query: strings.TrimSpace(q.Get("q")), OwnerNames: map[int64]string{}}
	if d.AdminView {
		var owners []ops.OwnerView
		err := s.adminCall(r, "owner.list", struct{}{}, &owners)
		switch {
		case adminWindowClosed(err):
			d.Locked = true
		case err != nil:
			s.agentFailed(w, r, "/dashboard", err)
			return
		}
		d.DisabledOwners = map[int64]bool{}
		for _, o := range owners {
			d.OwnerNames[o.ID] = o.Name
			if o.Disabled {
				d.DisabledOwners[o.ID] = true
			}
		}
		seen := map[int64]bool{}
		for _, v := range list {
			seen[v.OwnerID] = true
		}
		for _, o := range owners {
			seen[o.ID] = true
		}
		d.Owners, d.Owner = ownerChoices(seen, d.OwnerNames, q.Get("owner"))
	}
	if _, ok := vhostStatuses[q.Get("status")]; ok {
		d.Status = q.Get("status")
	}

	query := newTextQuery(d.Query)
	var matched []ops.VhostView
	for _, v := range list {
		switch {
		case d.Owner != "" && strconv.FormatInt(v.OwnerID, 10) != d.Owner,
			d.Status != "" && !vhostStatuses[d.Status](v),
			!vhostMatches(v, d.OwnerNames[v.OwnerID], query):
			continue
		}
		matched = append(matched, v)
	}
	page, _ := strconv.Atoi(q.Get("page"))
	d.Pager = newPager("/vhosts", filterValues("q", d.Query, "owner", d.Owner, "status", d.Status), page, len(matched), vhostPageSize)
	d.Pager.Label, d.Pager.Noun, d.Pager.One = "Vhost pages", "vhosts", "vhost"
	start := d.Pager.Offset(vhostPageSize)
	d.Vhosts = matched[start:min(start+vhostPageSize, len(matched))]
	s.render(w, r, http.StatusOK, "vhosts.html", Page{Title: "Vhosts", Data: d, Error: queryMessage(r, "error")})
}

// NewVhostData is what the create form offers: the PHP versions a new vhost may use, oldest
// first, with the newest preselected. An admin not acting as an owner gets the owners to act
// as instead, with their vhost counts.
type NewVhostData struct {
	PHPVersions []string
	DefaultPHP  string
	NeedsOwner  bool
	Owners      []ops.OwnerView
	VhostCounts map[int64]int
}

func (s *Server) newVhostPage(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	d := NewVhostData{NeedsOwner: id.OwnerID() == 0}
	if d.NeedsOwner {
		if !s.adminRead(w, r, "owner.list", struct{}{}, &d.Owners) {
			return
		}
		var vhosts []ops.VhostView
		if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &vhosts); err != nil {
			s.agentFailed(w, r, "/vhosts", err)
			return
		}
		d.VhostCounts = map[int64]int{}
		for _, v := range vhosts {
			d.VhostCounts[v.OwnerID]++
		}
	} else {
		var installed []string
		if err := s.agentCall(r, "php.version.list", struct{}{}, &installed); err != nil {
			s.agentFailed(w, r, "/vhosts", err)
			return
		}
		var owner ops.OwnerView
		if err := s.agentCall(r, "owner.get", ops.OwnerIDArgs{OwnerID: id.OwnerID()}, &owner); err != nil {
			s.agentFailed(w, r, "/vhosts", err)
			return
		}
		d.PHPVersions = offeredPHP(installed, owner.Limits.PHPVersions)
		if n := len(d.PHPVersions); n > 0 {
			d.DefaultPHP = d.PHPVersions[n-1]
		}
	}
	s.render(w, r, http.StatusOK, "vhost_new.html", Page{Title: "New vhost", Data: d, Error: queryMessage(r, "error")})
}

// offeredPHP returns the installed versions a new vhost may use, in release order: those not
// retired and, when the owner's limits name any, among them.
func offeredPHP(installed, allowed []string) []string {
	var out []string
	for _, v := range validate.PHPVersions {
		if slices.Contains(installed, v) && !validate.PHPRetired(v) && (len(allowed) == 0 || slices.Contains(allowed, v)) {
			out = append(out, v)
		}
	}
	return out
}

// domainList splits a form field of domains separated by spaces, commas, or new lines.
func domainList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

func (s *Server) createVhost(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	if id.OwnerID() == 0 {
		redirectError(w, r, "/vhosts/new", "Admins create vhosts while acting as an owner: choose one below.")
		return
	}
	args := ops.VhostCreateArgs{
		OwnerID:       id.OwnerID(),
		PrimaryDomain: strings.TrimSpace(r.PostFormValue("primary")),
		Aliases:       domainList(r.PostFormValue("aliases")),
	}
	if r.PostFormValue("kind") == "redirect" {
		rd := redirectArgs(r)
		args.Redirect = &rd
	} else {
		args.PHPVersion = r.PostFormValue("php")
		args.Database = strings.TrimSpace(r.PostFormValue("database"))
		args.AllowHTTP = r.PostFormValue("https_redirect") != "on"
	}
	s.startJob(w, r, "vhost.create", args, "/vhosts/new", "/vhosts")
}

// vhostPageData loads what the vhost page shows; on failure it has answered the request.
// vhostPageData reads what the named tab shows, or the overview when the vhost has no such tab.
func (s *Server) vhostPageData(w http.ResponseWriter, r *http.Request, tab string) (VhostPageData, bool) {
	var d ops.VhostDetail
	if err := s.agentCall(r, "vhost.get", ops.VhostIDArgs{VhostID: r.PathValue("id")}, &d); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return VhostPageData{}, false
	}
	admin := phpLimitsEditable(identityFrom(r))
	data := VhostPageData{Vhost: d, Tab: openVhostTab(d.VhostView, tab), SSHHost: s.cfg.Hostname, DBSocket: mariadb.Socket, PHPBounds: phpBounds,
		DumpsDir: ops.DumpsDir, TransferDir: ops.TransferDir, PHPLimitsEditable: admin, DBRemoteEditable: admin, MailEditable: admin}
	switch data.Tab {
	case tabOverview:
		s.readOverviewTab(r, &data)
	case tabPHP:
		if err := s.agentCall(r, "php.version.list", struct{}{}, &data.PHPVersions); err != nil {
			s.agentFailed(w, r, "/vhosts", err)
			return VhostPageData{}, false
		}
		if err := s.agentCall(r, "cron.list", ops.VhostIDArgs{VhostID: d.ID}, &data.Cron); err != nil {
			s.log.Warn("listing cron jobs failed", "vhost", d.ID, "err", err)
		}
	case tabDatabases:
		s.readDatabasesTab(r, &data)
	case tabFiles:
		s.readFilesTab(r, &data)
	case tabMail:
		s.readMailTab(r, &data)
	case tabBackups:
		var backups ops.VhostBackupsView
		if err := s.agentCall(r, "backup.vhost", ops.VhostIDArgs{VhostID: d.ID}, &backups); err != nil {
			s.log.Warn("listing backups failed", "vhost", d.ID, "err", err)
		} else {
			data.Backups = &backups
		}
	}
	return data, true
}

func (s *Server) readOverviewTab(r *http.Request, data *VhostPageData) {
	d := data.Vhost
	if err := s.agentCall(r, "cert.status", ops.VhostIDArgs{VhostID: d.ID}, &data.Vhost.Cert); err != nil {
		s.log.Warn("reading the certificate status failed", "vhost", d.ID, "err", err)
	}
	data.CertLabel, data.CertClass, _ = certPill(data.Vhost.Cert, s.now())
	if d.Redirect != nil {
		return
	}
	var temp ops.TempDomainView
	if err := s.agentCall(r, "tempdomain.get", struct{}{}, &temp); err != nil {
		s.log.Warn("reading the temporary domain failed", "err", err)
	}
	data.TempDomain = temp.Domain
}

func (s *Server) readFilesTab(r *http.Request, data *VhostPageData) {
	d := data.Vhost
	if d.Redirect != nil && !d.Storage {
		return
	}
	if err := s.agentCall(r, "files.archives.list", ops.VhostIDArgs{VhostID: d.ID}, &data.Archives); err != nil {
		s.log.Warn("listing archives failed", "vhost", d.ID, "err", err)
	}
	if d.Access != nil {
		if err := s.agentCall(r, "host.ssh.keys", struct{}{}, &data.HostKeys); err != nil {
			s.log.Warn("reading SSH host keys failed", "err", err)
		}
	}
}

func (s *Server) readMailTab(r *http.Request, data *VhostPageData) {
	var counts mailgw.SiteSummary
	if err := s.agentCall(r, "vhost.mail.summary", ops.VhostIDArgs{VhostID: data.Vhost.ID}, &counts); err == nil {
		data.MailCounts = &counts
	}
	if data.MailEditable {
		var relay ops.MailRelayView
		if err := s.agentCall(r, "mail.relay.get", struct{}{}, &relay); err == nil {
			data.NoRelay = relay.Host == ""
		}
	}
}

func (s *Server) readDatabasesTab(r *http.Request, data *VhostPageData) {
	d := data.Vhost
	if data.DBRemoteEditable {
		var listen ops.DBListenView
		if err := s.adminCall(r, "db.listen.get", struct{}{}, &listen); err == nil {
			data.NoListen = !slices.ContainsFunc(listen.Addresses, func(a state.DBListenAddress) bool { return !a.Disabled })
		}
	}
	if err := s.agentCall(r, "db.server.version", struct{}{}, &data.DBServer); err != nil {
		s.log.Warn("reading the MariaDB version failed", "err", err)
	}
	if len(d.Databases) > 0 {
		if err := s.agentCall(r, "db.info", ops.VhostIDArgs{VhostID: d.ID}, &data.DBInfo); err != nil {
			s.log.Warn("reading database details failed", "vhost", d.ID, "err", err)
		}
		if err := s.agentCall(r, "db.dumps.list", ops.VhostIDArgs{VhostID: d.ID}, &data.Dumps); err != nil {
			s.log.Warn("listing database dumps failed", "vhost", d.ID, "err", err)
		}
		data.LastExport = lastExports(d.Databases, data.Dumps)
		if err := s.agentCall(r, "pma.available", struct{}{}, &data.PMA); err != nil {
			s.log.Warn("reading phpMyAdmin availability failed", "err", err)
		}
	}
	if len(d.Databases) > 0 || len(d.DBUsers) > 0 {
		if err := s.agentCall(r, "dbuser.connections", ops.VhostIDArgs{VhostID: d.ID}, &data.Connections); err != nil {
			s.log.Warn("reading DB connections failed", "vhost", d.ID, "err", err)
		}
	}
}

func (s *Server) vhostPage(w http.ResponseWriter, r *http.Request) {
	data, ok := s.vhostPageData(w, r, r.URL.Query().Get("tab"))
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "vhost.html", Page{Title: data.title(), Data: data, Error: queryMessage(r, "error")})
}

// title names the open tab, so browser tabs and bookmarks tell them apart.
func (d VhostPageData) title() string {
	if d.Tab == tabOverview {
		return d.Vhost.Primary
	}
	return vhostTabLabels[d.Tab] + " · " + d.Vhost.Primary
}

// Tabs lists the vhost's tabs.
func (d VhostPageData) Tabs() []VhostTab { return vhostTabs(d.Vhost.VhostView) }

// VhostPageData is what the vhost page shows; Secret carries a password shown once.
type VhostPageData struct {
	Vhost ops.VhostDetail
	// Tab is the open tab; only what it shows is read.
	Tab         string
	PHPVersions []string
	Secret      *OneTimePassword
	// PHPLimitsEditable is set for an admin acting as no owner, the only one who changes them.
	PHPLimitsEditable bool
	// DBRemoteEditable is set for the same admin, the only one who turns a DB user's remote
	// access on or off. NoListen says, for that admin, that no listen address is enabled, so
	// remote access would reach nothing yet.
	DBRemoteEditable bool
	NoListen         bool
	// MailEditable is set for the same admin, the only one who turns a site's mail on or off.
	// NoRelay says, for that admin, that no mail relay is set, so messages would wait.
	MailEditable bool
	NoRelay      bool
	// MailCounts are the site's mail in the last 24 hours; nil when they could not be read.
	MailCounts *mailgw.SiteSummary
	// TempDomain is the domain temporary names are made under, empty when none is set.
	TempDomain string
	// SSHHost is where SFTP clients connect: the panel's hostname, which names this server.
	SSHHost  string
	HostKeys []ops.HostKeyView
	DBSocket string
	// DBServer is empty when the agent could not read it.
	DBServer  ops.DBServerView
	PHPBounds PHPBounds
	// Dumps are the files in the vhost's dumps directory; nil when they could not be listed.
	Dumps    []ops.DumpFile
	DumpsDir string
	// CertLabel and CertClass are the certificate's status badge.
	CertLabel, CertClass string
	// Archives are the files in the vhost's transfer directory; nil when they could not be listed.
	Archives []ops.DumpFile
	// Backups are the vhost's backups and the plans that make them; nil when they could not be
	// read.
	Backups     *ops.VhostBackupsView
	TransferDir string
	// DBInfo describes each database; nil when it could not be read.
	DBInfo map[string]ops.DatabaseInfo
	// LastExport is when each database was last exported into the dumps directory.
	LastExport map[string]time.Time
	// Cron is the vhost's cron jobs; nil when they could not be listed.
	Cron []ops.CronJobView
	// Connections maps each DB user to its connections; a user missing from it shows none.
	Connections map[string]*ops.Connections
	// PMA says whether owners can open phpMyAdmin.
	PMA ops.PMAAvailable
}

// MyISAM reports whether any database has a MyISAM table.
func (d VhostPageData) MyISAM() bool {
	for _, i := range d.DBInfo {
		if i.MyISAM > 0 {
			return true
		}
	}
	return false
}

// UTF8MB3 reports whether any database has a table in three-byte UTF-8.
func (d VhostPageData) UTF8MB3() bool {
	for _, i := range d.DBInfo {
		if i.UTF8MB3 > 0 {
			return true
		}
	}
	return false
}

// PHPBounds are the limits the PHP settings form offers, which the agent enforces.
type PHPBounds struct {
	MinMemoryMB, MaxUploadMB, MaxExecutionS int
}

var phpBounds = PHPBounds{validate.MinPHPMemoryMB, validate.MaxPHPUploadMB, validate.MaxPHPExecution}

// lastExports finds each database's newest export among the dumps, by the name an export
// gets: <database>-<time>.sql.gz.
func lastExports(databases []string, dumps []ops.DumpFile) map[string]time.Time {
	last := map[string]time.Time{}
	for _, db := range databases {
		for _, d := range dumps {
			if strings.HasPrefix(d.Name, db+"-") && strings.HasSuffix(d.Name, ".sql.gz") && d.ModTime.After(last[db]) {
				last[db] = d.ModTime
			}
		}
	}
	return last
}

func (s *Server) updateAliases(w http.ResponseWriter, r *http.Request) {
	args := ops.VhostUpdateArgs{VhostID: r.PathValue("id"), Aliases: domainList(r.PostFormValue("aliases"))}
	s.startJob(w, r, "vhost.update", args, vhostPath(r), vhostPath(r))
}

func (s *Server) switchPHP(w http.ResponseWriter, r *http.Request) {
	args := ops.VhostPHPSwitchArgs{VhostID: r.PathValue("id"), Version: r.PostFormValue("php")}
	s.startJob(w, r, "vhost.php.switch", args, vhostPath(r), vhostPath(r))
}

// setPHPSettings passes the form's numbers on as they are; a field that is not a number
// becomes 0, which the agent rejects with the field's allowed range.
// phpLimitsEditable reports whether id may change a vhost's PHP limits: an admin acting as no
// owner, as the agent requires.
func phpLimitsEditable(id *Identity) bool { return id.Admin() && id.Impersonating() == 0 }

func (s *Server) setPHPSettings(w http.ResponseWriter, r *http.Request) {
	if !phpLimitsEditable(identityFrom(r)) {
		redirectError(w, r, vhostPath(r), "Only an admin changes PHP limits.")
		return
	}
	num := func(name string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
		return n
	}
	args := ops.VhostPHPSettingsArgs{VhostID: r.PathValue("id"), MemoryLimitMB: num("memory_limit_mb"),
		UploadMaxMB: num("upload_max_mb"), MaxExecutionS: num("max_execution_s")}
	s.startJob(w, r, "vhost.php.settings", args, vhostPath(r), vhostPath(r))
}

// redirectArgs reads a redirect's target, code and path choice from a form; the agent
// validates them.
func redirectArgs(r *http.Request) ops.RedirectArgs {
	code, _ := strconv.Atoi(r.PostFormValue("code"))
	return ops.RedirectArgs{URL: strings.TrimSpace(r.PostFormValue("url")), Code: code, KeepPath: r.PostFormValue("keep_path") == "on"}
}

func (s *Server) setRedirect(w http.ResponseWriter, r *http.Request) {
	args := ops.VhostRedirectArgs{VhostID: r.PathValue("id"), RedirectArgs: redirectArgs(r)}
	if err := s.agentCall(r, "vhost.redirect.set", args, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	redirectFlash(w, r, vhostPath(r), "Redirect saved.")
}

// setStorage turns a redirect's private space on or off; off removes its SFTP account and files,
// so it needs a fresh step-up.
func (s *Server) setStorage(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.startJob(w, r, "vhost.storage.set", ops.VhostStorageArgs{VhostID: r.PathValue("id"), On: on}, vhostPath(r), vhostPath(r))
	}
}

// setTempName serves a site at a temporary name, or under its own domains again.
func (s *Server) setTempName(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.agentCall(r, "vhost.tempname.set", ops.VhostTempNameArgs{VhostID: r.PathValue("id"), On: on}, nil); err != nil {
			s.agentFailed(w, r, vhostPath(r), err)
			return
		}
		msg := "The site is served at its temporary name; its certificate arrives within a few minutes."
		if !on {
			msg = "The site is served under its own domains again; their certificate arrives within a few minutes."
		}
		redirectFlash(w, r, vhostPath(r), msg)
	}
}

func (s *Server) setHTTPSRedirect(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("enabled") == "on"
	args := ops.VhostHTTPSRedirectArgs{VhostID: r.PathValue("id"), Enabled: on}
	if err := s.agentCall(r, "vhost.https_redirect.set", args, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	flash := "Plain-HTTP visitors now go to HTTPS."
	if !on {
		flash = "The site now answers plain HTTP."
	}
	redirectFlash(w, r, vhostPath(r), flash)
}

// setVhostMail turns a site's mail on or off; only an admin acting as no owner may.
func (s *Server) setVhostMail(w http.ResponseWriter, r *http.Request) {
	if !phpLimitsEditable(identityFrom(r)) {
		redirectError(w, r, vhostPath(r), "Only an admin turns a site's mail on or off.")
		return
	}
	on := r.PostFormValue("mail") == "on"
	if err := s.adminCall(r, "vhost.mail.set", ops.VhostMailArgs{VhostID: r.PathValue("id"), Enabled: on}, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	flash := "Mail is off: the site's mail() fails, and messages it queued are not sent."
	if on {
		flash = "Mail is on: the site's mail() sends through the relay."
	}
	redirectFlash(w, r, vhostPath(r), flash)
}

func (s *Server) setVhostDirectMail(w http.ResponseWriter, r *http.Request) {
	if !phpLimitsEditable(identityFrom(r)) {
		redirectError(w, r, vhostPath(r), "Only an admin blocks a site's connections to outside mail services.")
		return
	}
	var blocked bool
	switch r.PostFormValue("direct") {
	case "block":
		blocked = true
	case "allow":
	default:
		redirectError(w, r, vhostPath(r), "Choose whether to block or allow outside mail services.")
		return
	}
	if err := s.adminCall(r, "vhost.mail.direct.set", ops.VhostDirectMailArgs{VhostID: r.PathValue("id"), Blocked: blocked}, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	flash := "The firewall no longer blocks the site's connections to outside mail services."
	if blocked {
		flash = "Blocked: the firewall refuses the site's connections to outside mail services."
	}
	redirectFlash(w, r, vhostPath(r), flash)
}

func (s *Server) setVhostLibrary(w http.ResponseWriter, r *http.Request) {
	args := ops.VhostLibraryArgs{VhostID: r.PathValue("id"), Enabled: r.PostFormValue("enabled") == "on"}
	s.startJob(w, r, "vhost.library.set", args, vhostPath(r), vhostPath(r))
}

func (s *Server) disableVhost(w http.ResponseWriter, r *http.Request) {
	back := formNext(r, vhostPath(r))
	s.startJob(w, r, "vhost.disable", ops.VhostIDArgs{VhostID: r.PathValue("id")}, back, back)
}

func (s *Server) enableVhost(w http.ResponseWriter, r *http.Request) {
	back := formNext(r, vhostPath(r))
	s.startJob(w, r, "vhost.enable", ops.VhostIDArgs{VhostID: r.PathValue("id")}, back, back)
}

var ownerPagePath = regexp.MustCompile(`^/admin/owners/[0-9]+$`)

// deleteVhost returns to the list the delete came from, or to the vhosts list: the vhost's own
// pages are gone once the delete finishes.
func (s *Server) deleteVhost(w http.ResponseWriter, r *http.Request) {
	args := ops.VhostDeleteArgs{VhostID: r.PathValue("id"), Confirm: strings.TrimSpace(r.PostFormValue("confirm"))}
	done := "/vhosts"
	if next := formNext(r, ""); next == "/dashboard" || next == "/vhosts" || strings.HasPrefix(next, "/vhosts?") || ownerPagePath.MatchString(next) {
		done = next
	}
	s.startJob(w, r, "vhost.delete", args, formNext(r, vhostPath(r)), done)
}

// formNext returns the local page a form asks to return to, or def when it names none.
func formNext(r *http.Request, def string) string {
	if next := r.PostFormValue("next"); next != "" {
		return safeNext(next)
	}
	return def
}

// simpleAction runs a quick agent operation and returns to the vhost page with a message.
func (s *Server) simpleAction(w http.ResponseWriter, r *http.Request, op string, args any, flash string) {
	if err := s.agentCall(r, op, args, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	redirectFlash(w, r, vhostPath(r), flash)
}

func (s *Server) useACME(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "cert.acme", ops.VhostIDArgs{VhostID: r.PathValue("id")},
		"Switched to Let's Encrypt. Until it issues a certificate, usually within minutes, browsers may warn visitors.")
}

func (s *Server) createDatabase(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "db.create", ops.DBArgs{VhostID: r.PathValue("id"), Suffix: r.PostFormValue("suffix")}, "Database created.")
}

func (s *Server) deleteDatabase(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "db.delete", ops.DBArgs{VhostID: r.PathValue("id"), Suffix: r.PathValue("suffix")}, "Database deleted.")
}

func (s *Server) exportDatabase(w http.ResponseWriter, r *http.Request) {
	args := ops.DBArgs{VhostID: r.PathValue("id"), Suffix: r.PathValue("suffix")}
	s.startJob(w, r, "db.export", args, vhostPath(r), vhostPath(r))
}

// importDatabase loads a dump from the vhost's dumps directory; it can drop and replace
// tables, so it needs a fresh sign-in like a deletion.
func (s *Server) importDatabase(w http.ResponseWriter, r *http.Request) {
	args := ops.DBImportArgs{VhostID: r.PathValue("id"), Suffix: r.PostFormValue("database"), File: r.PostFormValue("file"),
		Replace: r.PostFormValue("replace") != ""}
	s.startJob(w, r, "db.import", args, vhostPath(r), vhostPath(r))
}

// downloadDump streams a dump from a file the agent opened, so the web process reads only that
// file. A database copy is as sensitive as a delete, hence step-up.
func (s *Server) downloadDump(w http.ResponseWriter, r *http.Request) {
	s.download(w, r, "db.dumps.open")
}

// download streams a file the agent opened with op from the vhost's dumps or transfer folder.
func (s *Server) download(w http.ResponseWriter, r *http.Request, op string) {
	s.downloadFile(w, r, vhostPath(r), op, ops.DumpArgs{VhostID: r.PathValue("id"), File: r.PostFormValue("file")})
}

const (
	// maxDownloads bounds one user's downloads at once.
	maxDownloads = 4
	// downloadStallMax ends a download whose client has read nothing for this long.
	downloadStallMax = time.Minute
)

// downloadFile sends the file the agent opens for op as an attachment, within the user's
// download cap.
func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request, back, op string, args any) {
	user := identityFrom(r).User.ID
	if !s.downloads.take(user, maxDownloads) {
		http.Error(w, "too many downloads at once", http.StatusTooManyRequests)
		return
	}
	defer s.downloads.give(user)
	var meta ops.DumpFile
	f, err := s.agent.CallFile(r.Context(), op, identityFrom(r).Actor(), "", args, &meta)
	if err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	defer f.Close()
	s.serveDownload(w, r, meta, f)
}

// serveDownload sends f as an attachment named after it.
func (s *Server) serveDownload(w http.ResponseWriter, r *http.Request, meta ops.DumpFile, f io.ReadSeeker) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": meta.Name}))
	w.Header().Set("Cache-Control", "no-store")
	rc := http.NewResponseController(w)
	// The connection outlives the request, so its deadline must not.
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	http.ServeContent(stallWriter{ResponseWriter: w, rc: rc, stall: s.downloadStall}, r, meta.Name, meta.ModTime, f)
}

// stallWriter moves the write deadline forward before each write, so a download fails only
// when its client stops reading, not when it is merely long.
type stallWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
}

func (w stallWriter) Write(p []byte) (int, error) {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.stall))
	return w.ResponseWriter.Write(p)
}

func (s *Server) deleteDump(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "db.dumps.delete", ops.DumpArgs{VhostID: r.PathValue("id"), File: r.PostFormValue("file")}, "Dump deleted.")
}

func (s *Server) extractArchive(w http.ResponseWriter, r *http.Request) {
	args := ops.TransferExtractArgs{VhostID: r.PathValue("id"), File: r.PostFormValue("file"),
		Target: strings.Trim(strings.TrimSpace(r.PostFormValue("target")), "/"), Replace: r.PostFormValue("replace") != "",
		Unwrap: r.PostFormValue("unwrap") != ""}
	s.startJob(w, r, "files.extract", args, vhostPath(r), vhostPath(r))
}

func (s *Server) exportSite(w http.ResponseWriter, r *http.Request) {
	s.startJob(w, r, "files.export", ops.TransferExportArgs{VhostID: r.PathValue("id"), Scope: r.PostFormValue("scope")}, vhostPath(r), vhostPath(r))
}

func (s *Server) downloadArchive(w http.ResponseWriter, r *http.Request) {
	s.download(w, r, "files.archives.open")
}

func (s *Server) deleteArchive(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "files.archives.delete", ops.DumpArgs{VhostID: r.PathValue("id"), File: r.PostFormValue("file")}, "Archive deleted.")
}

func (s *Server) deleteDBUser(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "dbuser.delete", ops.DBArgs{VhostID: r.PathValue("id"), Suffix: r.PathValue("suffix")}, "DB user deleted.")
}

func dbSecret(c ops.DBCredentials) OneTimePassword {
	return OneTimePassword{Title: "New password", User: c.User, Password: c.Password, Note: "Shown only once."}
}

// showSecret renders the vhost page with a password the user sees only once.
func (s *Server) showSecret(w http.ResponseWriter, r *http.Request, secret OneTimePassword, flash string) {
	data, ok := s.vhostPageData(w, r, vhostActionTab(r))
	if !ok {
		return
	}
	data.Secret = &secret
	s.render(w, r, http.StatusOK, "vhost.html", Page{Title: data.title(), Flash: flash, Data: data})
}

func (s *Server) createDBUser(w http.ResponseWriter, r *http.Request) {
	args := ops.DBUserCreateArgs{VhostID: r.PathValue("id"), Suffix: r.PostFormValue("suffix"), Grants: mariadb.Privileges(r.PostFormValue("grants"))}
	var creds ops.DBCredentials
	if err := s.agentCall(r, "dbuser.create", args, &creds); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	flash := "DB user created. Copy the password now; it is shown only once."
	if r.PostFormValue("remote") == "on" && phpLimitsEditable(identityFrom(r)) {
		remote := ops.DBUserRemoteArgs{VhostID: args.VhostID, Suffix: args.Suffix, Remote: true}
		if err := s.adminCall(r, "dbuser.remote.set", remote, nil); err != nil {
			flash = "DB user created, but remote access was not turned on: " + agentMessage(err) + " Copy the password now; it is shown only once."
		} else {
			flash = "DB user created with remote access. Copy the password now; it is shown only once."
		}
	}
	s.showSecret(w, r, dbSecret(creds), flash)
}

// setDBUserRemote turns a DB user's remote access on or off; only an admin acting as no owner may.
func (s *Server) setDBUserRemote(w http.ResponseWriter, r *http.Request) {
	if !phpLimitsEditable(identityFrom(r)) {
		redirectError(w, r, vhostPath(r), "Only an admin changes remote access.")
		return
	}
	on := r.PostFormValue("remote") == "on"
	args := ops.DBUserRemoteArgs{VhostID: r.PathValue("id"), Suffix: r.PathValue("suffix"), Remote: on}
	if err := s.adminCall(r, "dbuser.remote.set", args, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	msg := "Remote access is off for " + args.VhostID + "_" + args.Suffix + "."
	if on {
		msg = args.VhostID + "_" + args.Suffix + " can now sign in from the database server's listen networks."
	}
	http.Redirect(w, r, withMessage(vhostPath(r), "flash", msg), http.StatusSeeOther)
}

func (s *Server) resetDBPassword(w http.ResponseWriter, r *http.Request) {
	var creds ops.DBCredentials
	if err := s.agentCall(r, "dbuser.password.reset", ops.DBArgs{VhostID: r.PathValue("id"), Suffix: r.PathValue("suffix")}, &creds); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	s.showSecret(w, r, dbSecret(creds), "New password set. Copy it now; it is shown only once.")
}

func (s *Server) createAccess(w http.ResponseWriter, r *http.Request) {
	password, generated, err := sftpPassword(r, strings.TrimSpace(r.PostFormValue("key")) == "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	args := ops.AccessCreateArgs{VhostID: r.PathValue("id"), Password: password}
	if k := strings.TrimSpace(r.PostFormValue("key")); k != "" {
		args.Keys = []string{k}
	}
	if !generated {
		s.startJob(w, r, "access.create", args, vhostPath(r), vhostPath(r))
		return
	}
	s.startJobShowingPassword(w, r, "access.create", args, vhostPath(r), vhostPath(r),
		OneTimePassword{Title: "SFTP password", User: args.VhostID, Password: password, Note: "Shown only once. It works once the account is created."})
}

func (s *Server) deleteAccess(w http.ResponseWriter, r *http.Request) {
	s.startJob(w, r, "access.delete", ops.VhostIDArgs{VhostID: r.PathValue("id")}, vhostPath(r), vhostPath(r))
}

func (s *Server) setAccessPassword(w http.ResponseWriter, r *http.Request) {
	password, generated, err := sftpPassword(r, true)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	args := ops.AccessPasswordArgs{VhostID: r.PathValue("id"), Password: password}
	if !generated {
		s.simpleAction(w, r, "access.password", args, "SFTP password changed.")
		return
	}
	if err := s.agentCall(r, "access.password", args, nil); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	s.showSecret(w, r, OneTimePassword{Title: "New SFTP password", User: args.VhostID, Password: password, Note: "Shown only once."}, "SFTP password changed.")
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "access.key.add", ops.AccessKeyArgs{Account: r.PathValue("id"), PublicKey: strings.TrimSpace(r.PostFormValue("key"))}, "Key added.")
}

func (s *Server) removeKey(w http.ResponseWriter, r *http.Request) {
	s.simpleAction(w, r, "access.key.remove", ops.AccessKeyArgs{Account: r.PathValue("id"), PublicKey: r.PostFormValue("key")}, "Key removed.")
}

func (s *Server) uploadCert(w http.ResponseWriter, r *http.Request) {
	args := ops.CertUploadArgs{VhostID: r.PathValue("id"), ChainPEM: r.PostFormValue("chain"), KeyPEM: r.PostFormValue("key")}
	s.simpleAction(w, r, "cert.upload", args, "Certificate installed.")
}

func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request, d DashboardData) {
	if err := s.agentCall(r, "vhost.list", ops.VhostListArgs{}, &d.Vhosts); err != nil {
		if agentDown(err) {
			s.log.Error("the agent is not answering", "err", err)
			d.Admin = &AdminOverview{Version: Version, BuildTitle: buildTitle(Build), AgentDown: true}
			s.render(w, r, http.StatusOK, "dashboard.html", Page{Title: "Dashboard", Data: d})
			return
		}
		s.agentFailed(w, r, "/security", err)
		return
	}
	ov := &AdminOverview{Version: Version, BuildTitle: buildTitle(Build), Vhosts: len(d.Vhosts)}
	for _, v := range d.Vhosts {
		switch v.Status {
		case state.VhostActive:
			ov.Active++
		case state.VhostSuspended:
			ov.Suspended++
		default:
			ov.Other++
		}
	}
	users, err := s.store.ListUsers(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, u := range users {
		if u.Role == store.RoleAdmin {
			ov.Admins++
		}
	}
	if err := s.agentCall(r, "php.version.list", struct{}{}, &ov.PHPVersions); err != nil {
		s.log.Warn("reading PHP versions failed", "err", err)
	}
	if err := s.agentCall(r, "db.server.version", struct{}{}, &ov.DBServer); err != nil {
		s.log.Warn("reading the MariaDB version failed", "err", err)
	}
	var mail ops.MailSummaryView
	if err := s.agentCall(r, "mail.summary", struct{}{}, &mail); err != nil {
		s.log.Warn("reading the mail gateway's state failed", "err", err)
	} else {
		ov.Mail = mailTile(mail)
	}
	if backups := s.backupSummary(r, 0); backups != nil {
		ov.BackupsOK = true
		ov.BackupsFailed, ov.Unplanned = backupProblems(backups)
	}

	var owners []ops.OwnerView
	err = s.adminCall(r, "owner.list", struct{}{}, &owners)
	switch {
	case adminWindowClosed(err):
		ov.Locked = true
	case err != nil:
		s.agentFailed(w, r, "/security", err)
		return
	default:
		ov.Owners = len(owners)
		var check ops.DBServerCheck
		if err := s.adminCall(r, "db.server.check", struct{}{}, &check); err != nil {
			s.log.Warn("checking MariaDB's system tables failed", "err", err)
		}
		ov.DBUpgradeNeeded = check.UpgradeNeeded
		var disks []ops.DiskView
		if err := s.adminCall(r, "server.disks", struct{}{}, &disks); err != nil {
			s.log.Warn("reading disk space failed", "err", err)
		} else {
			ov.Disks, ov.DiskClass = diskRows(disks)
		}
		var load ops.LoadView
		if err := s.adminCall(r, "server.load", struct{}{}, &load); err != nil {
			s.log.Warn("reading the server's load failed", "err", err)
		} else {
			ov.Load = loadTile(load)
		}
		var pma ops.PMAView
		if err := s.adminCall(r, "pma.status", struct{}{}, &pma); err != nil {
			s.log.Warn("reading phpMyAdmin's state failed", "err", err)
		} else {
			ov.PMA = &pma
		}
		var health []ops.VhostHealth
		if err := s.adminCall(r, "server.health", struct{}{}, &health); err != nil {
			s.log.Warn("reading server health failed", "err", err)
		} else {
			ov.HealthOK = true
			ov.Problems, ov.CertProblems = healthProblems(health, ov.DBUpgradeNeeded, s.now())
		}
	}
	d.Admin = ov
	s.render(w, r, http.StatusOK, "dashboard.html", Page{Title: "Dashboard", Data: d})
}

// backupProblems counts the backup items whose last backup failed and those no enabled plan
// covers.
func backupProblems(items map[string]ops.BackupItemView) (failed, unplanned int) {
	for _, it := range items {
		if it.Last != nil && it.Last.Result == state.BackupFailed {
			failed++
		}
		if len(it.Plans) == 0 {
			unplanned++
		}
	}
	return failed, unplanned
}

// CertData is what the certificate page shows.
type CertData struct {
	Vhost                ops.VhostView
	Cert                 ops.CertStatus
	CertLabel, CertClass string
	Lines                []string
	// LogOK is false when the agent could not read the front error log.
	LogOK bool
}

func (s *Server) certPage(w http.ResponseWriter, r *http.Request) {
	var d CertData
	args := ops.VhostIDArgs{VhostID: r.PathValue("id")}
	if err := s.agentCall(r, "vhost.get", args, &d.Vhost); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return
	}
	if err := s.agentCall(r, "cert.status", args, &d.Cert); err != nil {
		s.agentFailed(w, r, vhostPath(r), err)
		return
	}
	d.CertLabel, d.CertClass, _ = certPill(d.Cert, s.now())
	var log ops.CertLogView
	if err := s.agentCall(r, "cert.log", args, &log); err != nil {
		s.log.Warn("reading the certificate log failed", "vhost", d.Vhost.ID, "err", err)
	} else {
		d.Lines, d.LogOK = log.Lines, true
	}
	s.render(w, r, http.StatusOK, "cert.html", Page{Title: "Certificate · " + d.Vhost.Primary, Data: d})
}
