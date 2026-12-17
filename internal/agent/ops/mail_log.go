package ops

import (
	"context"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/state"
)

// maxMailLogPage bounds the messages one vhost.mail.log call returns.
const maxMailLogPage = 200

// VhostMailLogArgs are the arguments of vhost.mail.log: one page of the site's mail log,
// newest first, optionally only the messages in one status (queued, sent or failed).
type VhostMailLogArgs struct {
	VhostID string `json:"vhost_id"`
	Status  string `json:"status,omitempty"`
	Offset  int    `json:"offset,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

func registerMailLog(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.mail.log", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostMailLogArgs](c)
		if err != nil {
			return nil, err
		}
		switch args.Status {
		case "", "queued", "sent", "failed":
		default:
			return nil, api.Errorf(api.CodeInvalidArgument, "unknown mail status %q", args.Status)
		}
		if args.Offset < 0 || args.Limit < 0 || args.Limit > maxMailLogPage {
			return nil, api.Errorf(api.CodeInvalidArgument, "a page holds up to %d messages from a non-negative offset", maxMailLogPage)
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		page, err := mailgw.QueryLog(ctx, h.mailSocket(), mailgw.LogQuery{Site: sv.ID, Status: args.Status, Offset: args.Offset, Limit: args.Limit})
		if err != nil {
			return nil, api.Errorf(api.CodeApplyFailed, "reading the mail log failed: %v", err)
		}
		return page, nil
	}})
}

func (h *Host) mailSocket() string {
	if h.MailSocket != "" {
		return h.MailSocket
	}
	return mailgw.SocketPath
}
