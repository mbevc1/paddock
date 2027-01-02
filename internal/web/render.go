package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"

	"github.com/mbevc1/paddock/internal/validate"
)

// Page is what every template receives.
type Page struct {
	Title    string
	Identity *Identity
	Flash    string
	Error    string
	Unread   int
	Data     any
	// Path is the request's path, which the navigation marks as current.
	Path string
	// unlocked asks the agent, once, whether the admin window is open; nil for anyone else.
	unlocked func() bool
	// staleStepUp says an admin's step-up check is older than 5 minutes.
	staleStepUp bool
	// Theme is this browser's choice of system, light or dark.
	Theme string
	// Acting names the owner an admin acts as, for the banner.
	Acting *ActingAs
}

// Unlocked says the admin window is open, so admin forms need no TOTP code. Templates call it
// only where a form would ask for one, since the agent logs the question.
func (p Page) Unlocked() bool { return p.unlocked != nil && p.unlocked() }

// AskCode says a step-up form asks an admin for an authenticator code: the step-up check is
// stale and the admin window is closed.
func (p Page) AskCode() bool { return p.staleStepUp && !p.Unlocked() }

// ActingAs is the owner an admin acts as; Name is empty when it could not be read.
type ActingAs struct {
	ID   int64
	Name string
}

// Active reports whether the page belongs to the section at prefix, for the navigation.
func (p Page) Active(prefix string) bool {
	return p.Path == prefix || strings.HasPrefix(p.Path, prefix+"/")
}

// Can lets templates show only the actions the user may take: {{if .Can "vhost.manage"}}.
func (p Page) Can(perm string) bool { return p.Identity.Can(Permission(perm)) }

// ActsAsOwner reports whether the session works as an owner: an owner, or an admin acting as one.
func (p Page) ActsAsOwner() bool { return p.Identity != nil && p.Identity.Actor().OwnerID != 0 }

// CSRF returns the session's CSRF token for forms.
func (p Page) CSRF() string {
	if p.Identity == nil {
		return ""
	}
	return p.Identity.Session.CSRFToken
}

// HXHeaders is the hx-headers value that sends the CSRF token with every htmx request.
func (p Page) HXHeaders() string { return fmt.Sprintf(`{"%s": "%s"}`, csrfHeader, p.CSRF()) }

var funcs = template.FuncMap{
	"time": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"date":          func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"static":        staticURL,
	"phpVersions":   func() []string { return validate.PHPVersions },
	"retired":       validate.PHPRetired,
	"phpEnd":        validate.PHPSecurityEnd,
	"phpSupport":    phpSupport,
	"cronIntervals": func() []int { return validate.CronIntervals },
	"cronWeekdays":  func() []string { return validate.CronWeekdays },
	"cronKinds":     func() []string { return []string{"hourly", "daily", "weekly"} },
	"newCron":       func() CronForm { return newCronForm },
	"redirectForm": func(url string, code int, keepPath bool) ops.RedirectArgs {
		return ops.RedirectArgs{URL: url, Code: code, KeepPath: keepPath}
	},
	"size":     humanSize,
	"duration": duration,
	"size64":   func(b uint64) string { return humanSize(int64(min(b, math.MaxInt64))) },
	"mb":       func(b int64) string { return fmt.Sprintf("%.1f MB", float64(b)/(1<<20)) },
	"join":     strings.Join,
	"add":      func(a, b int) int { return a + b },
	"sub":      func(a, b int) int { return a - b },
	"labels":   func(domain string) []string { return strings.Split(domain, ".") },
	"has": func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	},
	// pdo returns the PHP line that opens a database as the vhost's own user. Database names
	// hold only lowercase letters, digits and underscores, so they need no PHP escaping.
	"pdo": func(db string) string {
		return "$db = new PDO('mysql:unix_socket=' . getenv('DB_SOCKET') . ';dbname=" + db + "', getenv('DB_USER'));"
	},
	"sftpSection": func(p Page, d OwnerAccountData, base string, own bool) SFTPSection {
		return SFTPSection{Page: p, Data: d, Base: base, Own: own}
	},
	"vhostRow": func(t VhostTable, v ops.VhostView) VhostRow {
		return VhostRow{Page: t.Page, V: v, Admin: t.Admin, Locked: t.Locked, OwnerDisabled: t.DisabledOwners[v.OwnerID], Next: t.Next}
	},
	"userSites":    userSites,
	"vhostTable":   func(p Page, l VhostList) VhostTable { return VhostTable{Page: p, VhostList: l} },
	"limitsInputs": func(l ops.LimitsView, php []string) LimitsInputs { return LimitsInputs{Limits: l, PHPVersions: php} },
	"oneTimePassword": func(title, user, password, note string) OneTimePassword {
		return OneTimePassword{Title: title, User: user, Password: password, Note: note}
	},
	"ownerFilter": func(owners []VhostOwner, chosen string) OwnerFilter {
		return OwnerFilter{Owners: owners, Chosen: chosen}
	},
	"vhostOwner": func(t VhostTable, v ops.VhostView) VhostOwnerCell {
		return VhostOwnerCell{ID: v.OwnerID, Name: t.OwnerNames[v.OwnerID]}
	},
	"vhostMailCell": func(t VhostTable, v ops.VhostView) MailCell {
		return MailCell{ID: v.ID, On: v.MailEnabled, External: v.ExternalMail, Redirect: v.Redirect != nil, Counts: t.Mail[v.ID]}
	},
	"healthMailCell": func(h HealthRow) MailCell {
		return MailCell{ID: h.ID, On: h.MailEnabled, External: h.ExternalMail, Counts: h.Mail}
	},
	"backupHover": func(at time.Time, plan string, covering []string) BackupHover {
		return BackupHover{At: at, Plan: plan, Covering: covering}
	},
	"certCell": func(p Page, id string, pill CertPill, prefix string) CertCell {
		return CertCell{Page: p, ID: id, Pill: pill, Prefix: prefix}
	},
	// suffix returns the part of a database or DB user name after "<vhost id>_".
	"suffix": func(name, vhostID string) string { return strings.TrimPrefix(name, vhostID+"_") },
}

// phpSupport returns the badge class for a PHP version's security support: active while it
// has more than ops.PHPWarnWindow left, warn within it, failed once retired, and none for a
// version without a known end.
func phpSupport(v string) string {
	end, err := time.Parse(time.DateOnly, validate.PHPSecurityEnd(v))
	switch {
	case err != nil:
		return ""
	case validate.PHPRetired(v):
		return "failed"
	case validate.PHPClock().Add(ops.PHPWarnWindow).Before(end):
		return "active"
	}
	return "warn"
}

// humanSize formats a byte count for people: 512 B, 48 KB, 3.4 MB, 1.2 GB.
func humanSize(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	if b < unit*unit {
		return fmt.Sprintf("%d KB", b/unit)
	}
	v, suffix := float64(b)/(unit*unit), "MB"
	if v >= unit {
		v, suffix = v/unit, "GB"
	}
	return fmt.Sprintf("%.1f %s", v, suffix)
}

// OwnerFilter is an owner dropdown's choices and the one picked.
type OwnerFilter struct {
	Owners []VhostOwner
	Chosen string
}

// VhostOwnerCell is a vhost's owner in a vhost table; Name is empty while it is unknown.
type VhostOwnerCell struct {
	ID   int64
	Name string
}

// CertCell is a vhost's certificate pill on a page; Prefix comes before its label.
type CertCell struct {
	Page   Page
	ID     string
	Pill   CertPill
	Prefix string
}

// VhostTable is a VhostList with the page it is drawn on.
type VhostTable struct {
	Page Page
	VhostList
}

// VhostRow is what the shared vhost row buttons in _vhost_row.html need. Admin is an admin
// not acting as an owner; Locked says admin actions need a TOTP code; OwnerDisabled hides
// acting as the owner; Next is the page to return to.
type VhostRow struct {
	Page          Page
	V             ops.VhostView
	Admin         bool
	Locked        bool
	OwnerDisabled bool
	Next          string
}

// parsePages builds one template set per page, each with the shared layout and partials.
// parsedPages parses the pages once per process: they depend only on the embedded files and
// funcs, and a parsed template may be executed from many goroutines at once.
var parsedPages = sync.OnceValues(parsePages)

func parsePages() (map[string]*template.Template, error) {
	entries, err := fs.Glob(templateFiles, "templates/*.html")
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, e := range entries {
		name := strings.TrimPrefix(e, "templates/")
		if name == "layout.html" || strings.HasPrefix(name, "_") {
			continue
		}
		t, err := template.New(name).Funcs(funcs).ParseFS(templateFiles, "templates/layout.html", "templates/_*.html", e)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		pages[name] = t
	}
	return pages, nil
}

// render writes a page with the layout. Templates that define "fragment" can be rendered alone
// for htmx requests.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, p Page) {
	t, ok := s.pages[page]
	if !ok {
		s.serverError(w, r, fmt.Errorf("no template %s", page))
		return
	}
	if p.Identity == nil {
		p.Identity = identityFrom(r)
	}
	p.Path = r.URL.Path
	p.Theme = themeOf(r)
	if p.Identity != nil && p.Identity.Impersonating() != 0 {
		p.Acting = s.actingAs(r, p.Identity.Impersonating())
	}
	if p.Identity != nil && !p.Identity.Pending && p.Identity.Admin() {
		p.unlocked = sync.OnceValue(func() bool {
			locked, err := s.adminLocked(r)
			return !locked && err == nil
		})
		p.staleStepUp = s.now().Sub(p.Identity.Session.AuthAt) > stepUpWindow
	}
	if p.Identity != nil && !p.Identity.Pending {
		if n, err := s.store.UnreadCount(r.Context(), p.Identity.User.ID); err == nil {
			p.Unread = n
		}
	}
	if p.Flash == "" {
		p.Flash = queryMessage(r, "flash")
	}
	if p.Error == "" {
		p.Error = queryMessage(r, "error")
	}
	root := "layout"
	if r.Header.Get("HX-Request") == "true" && t.Lookup("fragment") != nil {
		root = "fragment"
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, root, p); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// redirectFlash sends the browser to a local path with a message to show.
func redirectFlash(w http.ResponseWriter, r *http.Request, path, flash string) {
	http.Redirect(w, r, withFlash(path, flash), http.StatusSeeOther) // #nosec G710 -- withFlash keeps the target a local path.
}

// withFlash returns the local path with a message to show added to its query.
func withFlash(path, flash string) string {
	target := safeNext(path)
	if flash != "" {
		target = withMessage(target, "flash", flash)
	}
	return target
}

// actingAs reads the owner's name from the agent on every page, so a rename shows at once.
// The admin acts as the owner, not as one of its users, so no username is shown.
func (s *Server) actingAs(r *http.Request, ownerID int64) *ActingAs {
	a := &ActingAs{ID: ownerID}
	var o ops.OwnerView
	if err := s.agentCall(r, "owner.get", ops.OwnerIDArgs{OwnerID: ownerID}, &o); err == nil {
		a.Name = o.Name
	} else {
		s.log.Warn("reading the owner for the acting banner failed", "owner", ownerID, "err", err)
	}
	return a
}
