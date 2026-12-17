package web

import "github.com/mbevc1/paddock/internal/agent/ops"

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
