package web

import (
	"net/http"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/mailgw"
)

// MailTile is the dashboard's mail tile; Badge names a gateway or relay problem.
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

// MailCell is a vhost's Mail cell in the vhost tables and on the Status page.
type MailCell struct {
	ID           string
	On, Redirect bool
	// External says the site may connect to outside mail services itself.
	External bool
	Counts   *mailgw.SiteSummary
}

// mailCounts returns each visible site's mail counts by vhost ID; nil when they could not be read.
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
