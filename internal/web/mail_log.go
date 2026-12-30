package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/mailgw"
)

const mailLogPageSize = 50

// MailLogData is one page of a site's mail log.
type MailLogData struct {
	Vhost  ops.VhostDetail
	Status string
	Pager  Pager
	Rows   []MailLogRow
	// Blocked is the site's refused connections to mail servers; nil when they could not be read.
	Blocked *ops.MailBlockedView
	// Direct is the site's own connections to outside mail servers; nil when they could not be
	// read.
	Direct *ops.MailDirectView
}

// MailLogRow is one message; Script drops the uid PHP puts before the file name.
type MailLogRow struct {
	mailgw.LogEntry
	Badge, Label string
}

func (s *Server) mailLogPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := MailLogData{}
	if st := q.Get("status"); st == "queued" || st == "sent" || st == "failed" {
		d.Status = st
	}
	if err := s.agentCall(r, "vhost.get", ops.VhostIDArgs{VhostID: r.PathValue("id")}, &d.Vhost); err != nil {
		s.agentFailed(w, r, "/vhosts", err)
		return
	}
	var blocked ops.MailBlockedView
	if err := s.agentCall(r, "vhost.mail.blocked", ops.VhostIDArgs{VhostID: d.Vhost.ID}, &blocked); err != nil {
		s.log.Error("reading blocked mail connections failed", "vhost", d.Vhost.ID, "err", err)
	} else {
		d.Blocked = &blocked
	}
	var direct ops.MailDirectView
	if err := s.agentCall(r, "vhost.mail.direct", ops.VhostIDArgs{VhostID: d.Vhost.ID}, &direct); err != nil {
		s.log.Error("reading direct mail connections failed", "vhost", d.Vhost.ID, "err", err)
	} else {
		d.Direct = &direct
	}
	requested, _ := strconv.Atoi(q.Get("page"))
	requested = max(requested, 1)
	path := "/vhosts/" + d.Vhost.ID + "/mail"
	var page mailgw.LogPage
	read := func(n int) bool {
		args := ops.VhostMailLogArgs{VhostID: d.Vhost.ID, Status: d.Status, Offset: (n - 1) * mailLogPageSize, Limit: mailLogPageSize}
		if err := s.agentCall(r, "vhost.mail.log", args, &page); err != nil {
			s.agentFailed(w, r, vhostPath(r), err)
			return false
		}
		return true
	}
	if !read(requested) {
		return
	}
	d.Pager = newPager(path, filterValues("status", d.Status), requested, page.Total, mailLogPageSize)
	if d.Pager.Page != requested && !read(d.Pager.Page) {
		return
	}
	d.Pager.Label, d.Pager.Noun, d.Pager.One, d.Pager.Steps = "Mail log pages", "messages", "message", auditSteps
	for _, e := range page.Entries {
		row := MailLogRow{LogEntry: e}
		if _, file, ok := strings.Cut(e.Script, ":"); ok {
			row.Script = file
		}
		switch e.Status {
		case "sent":
			row.Badge, row.Label = "active", "sent"
		case "failed":
			row.Badge, row.Label = "failed", "failed"
		default:
			row.Badge, row.Label = "warn", "waiting"
		}
		d.Rows = append(d.Rows, row)
	}
	s.render(w, r, http.StatusOK, "mail_log.html", Page{Title: "Mail log · " + d.Vhost.Primary, Data: d})
}
