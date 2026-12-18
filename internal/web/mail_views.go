package web

import (
	"net/http"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/mailgw"
)

// MailTile is the dashboard's mail tile. Class colors it; Badge names a gateway or relay
// problem, with Title its detail.
type MailTile struct {
	ops.MailSummaryView
	Class, Badge, Title string
}

func mailTile(v ops.MailSummaryView) *MailTile {
	t := &MailTile{MailSummaryView: v}
	switch {
	case v.Gateway != "":
		t.Class, t.Badge, t.Title = "alert", "gateway not answering", v.Gateway
	case v.RelaySet && v.Relay.Error != "" && v.Relay.ErrorAt.After(v.Relay.OKAt):
		t.Class, t.Badge, t.Title = "alert", "relay failing", v.Relay.Error
	case v.Failed > 0 || v.Held > 0:
		t.Class = "warn"
	}
	return t
}

// MailCell is a vhost's Mail cell in the vhost tables and on the Status page: on or off,
// with its counts for the last 24 hours when they were read, or a dash for a redirect.
type MailCell struct {
	ID           string
	On, Redirect bool
	Counts       *mailgw.SiteSummary
}

// mailCounts returns each visible site's mail in the last 24 hours by vhost ID, for one owner
// or every owner the caller sees; nil when the counts could not be read.
func (s *Server) mailCounts(r *http.Request, owner int64) map[string]*mailgw.SiteSummary {
	var counts []mailgw.SiteSummary
	if err := s.agentCall(r, "vhost.mail.counts", ops.VhostListArgs{OwnerID: owner}, &counts); err != nil {
		s.log.Warn("reading mail counts failed", "owner", owner, "err", err)
		return nil
	}
	out := make(map[string]*mailgw.SiteSummary, len(counts))
	for i := range counts {
		out[counts[i].Site] = &counts[i]
	}
	return out
}
