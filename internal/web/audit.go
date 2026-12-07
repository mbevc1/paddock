package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/web/store"
)

// auditPageSize is how many audit entries one page shows.
const auditPageSize = 25

// AuditData is one page of the audit entries that match the filter, newest first: page Page
// of Pages, out of Total matching entries.
type AuditData struct {
	Rows               []AuditRow
	Page, Pages, Total int
	// Query, User and Result are the filter as the form sends it.
	Query, User, Result string
	Users               []AuditUser
}

// AuditUser is one choice of the filter's user list.
type AuditUser struct{ Value, Label string }

// AuditRow is one audit entry as the page shows it.
type AuditRow struct {
	Time  time.Time
	Op    string
	Actor string
	// ActorFilter is the user filter value that finds the actor's entries, or "" for none.
	ActorFilter string
	Args        []string
	Result      string
	// Job is the job ID of a job's entry, whose Result is the job's outcome.
	Job string
	OK  bool
}

// Filtered reports whether the page shows only some entries.
func (d AuditData) Filtered() bool { return d.Query != "" || d.User != "" || d.Result != "" }

// PageURL returns the address of page n with the same filter.
func (d AuditData) PageURL(n int) string { return d.url(d.User, n) }

// UserURL returns the address of the first page of entries for user, with the rest of the
// filter kept.
func (d AuditData) UserURL(user string) string { return d.url(user, 1) }

func (d AuditData) url(user string, n int) string {
	v := url.Values{}
	for k, val := range map[string]string{"q": d.Query, "user": user, "result": d.Result} {
		if val != "" {
			v.Set(k, val)
		}
	}
	if n > 1 {
		v.Set("page", strconv.Itoa(n))
	}
	if len(v) == 0 {
		return "/admin/audit"
	}
	return "/admin/audit?" + v.Encode()
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := AuditData{Query: strings.TrimSpace(q.Get("q"))}
	var f ops.AuditFilterArgs
	f.Query = d.Query
	if u := q.Get("user"); u == "root" {
		d.User, f.Root = u, true
	} else if id, err := strconv.ParseInt(u, 10, 64); err == nil && id > 0 {
		d.User, f.UserID = u, id
	}
	if res := q.Get("result"); res == state.AuditOK || res == state.AuditFailed {
		d.Result, f.Result = res, res
	}

	var count ops.AuditCount
	if !s.adminRead(w, r, "audit.count", f, &count) {
		return
	}
	d.Total = count.Total
	d.Pages = max(1, (count.Total+auditPageSize-1)/auditPageSize)
	d.Page, _ = strconv.Atoi(q.Get("page"))
	d.Page = min(max(d.Page, 1), d.Pages)
	var entries []state.AuditEntry
	if !s.adminRead(w, r, "audit.list", ops.AuditListArgs{AuditFilterArgs: f, Offset: (d.Page - 1) * auditPageSize, Limit: auditPageSize}, &entries) {
		return
	}
	var owners []ops.OwnerView
	if !s.adminRead(w, r, "owner.list", struct{}{}, &owners) {
		return
	}
	users, err := s.store.ListUsers(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	names := auditNames{users: map[int64]string{}, owners: map[int64]string{}}
	d.Users = []AuditUser{{Value: "root", Label: "root"}}
	for _, u := range users {
		names.users[u.ID] = u.Username
		label := u.Username
		if u.Role == store.RoleAdmin {
			label += " (admin)"
		}
		d.Users = append(d.Users, AuditUser{Value: strconv.FormatInt(u.ID, 10), Label: label})
	}
	for _, o := range owners {
		names.owners[o.ID] = o.Name
	}
	for _, e := range entries {
		d.Rows = append(d.Rows, names.row(e))
	}
	s.render(w, r, http.StatusOK, "audit.html", Page{Title: "Audit log", Data: d})
}

type auditNames struct{ users, owners map[int64]string }

func (n auditNames) user(id int64) string {
	if name, ok := n.users[id]; ok {
		return name
	}
	return "user " + strconv.FormatInt(id, 10)
}

func (n auditNames) row(e state.AuditEntry) AuditRow {
	row := AuditRow{Time: e.Time, Op: e.Op, Args: auditArgs(e.Args), Result: e.Result}
	row.Actor, row.ActorFilter = n.actor(e.Actor)
	if rest, ok := strings.CutPrefix(e.Result, "job "); ok {
		if id, outcome, ok := strings.Cut(rest, ": "); ok {
			row.Job, row.Result = id, outcome
		}
	}
	row.OK = row.Result == state.AuditOK
	return row
}

func (n auditNames) actor(raw string) (label, filter string) {
	var a struct {
		CallerUID      uint32 `json:"caller_uid"`
		UserID         int64  `json:"user_id"`
		OwnerID        int64  `json:"owner_id"`
		ImpersonatedBy int64  `json:"impersonated_by"`
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return raw, ""
	}
	switch {
	case a.ImpersonatedBy != 0:
		owner := n.owners[a.OwnerID]
		if owner == "" {
			owner = "owner"
		}
		return n.user(a.ImpersonatedBy) + " as " + owner + " [" + strconv.FormatInt(a.OwnerID, 10) + "]", strconv.FormatInt(a.UserID, 10)
	case a.UserID != 0:
		return n.user(a.UserID), strconv.FormatInt(a.UserID, 10)
	case a.CallerUID == 0:
		return "root", "root"
	default:
		return "panel", ""
	}
}

// auditArgs returns an entry's arguments as key=value pairs in key order. Nested objects
// become dotted keys, lists of strings are joined with commas, and other values stay JSON.
func auditArgs(raw string) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		if raw == "" || raw == "{}" {
			return nil
		}
		return []string{raw}
	}
	var out []string
	flattenArgs("", m, &out)
	return out
}

func flattenArgs(prefix string, m map[string]json.RawMessage, out *[]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := m[k]
		var nested map[string]json.RawMessage
		if json.Unmarshal(v, &nested) == nil && nested != nil {
			flattenArgs(prefix+k+".", nested, out)
			continue
		}
		val := string(v)
		var str string
		var list []string
		if json.Unmarshal(v, &str) == nil {
			val = str
		} else if json.Unmarshal(v, &list) == nil && list != nil {
			val = strings.Join(list, ", ")
		}
		*out = append(*out, prefix+k+"="+val)
	}
}
