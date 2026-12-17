package mailgw

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	// maxLogPage bounds the messages one log query returns.
	maxLogPage     = 200
	defaultLogPage = 50
)

// LogQuery asks for one page of a site's mail log, newest first. Status, when set, keeps
// only the messages in it: queued, sent or failed.
type LogQuery struct {
	Site   string `json:"site"`
	Status string `json:"status,omitempty"`
	Offset int    `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// LogEntry is one message in a site's mail log. NextTry matters while it is queued; DoneAt
// is set once it was sent or failed, and Reason holds the last refusal or error.
type LogEntry struct {
	ID         int64      `json:"id"`
	QueuedAt   time.Time  `json:"queued_at"`
	Status     string     `json:"status"`
	Sender     string     `json:"sender"`
	Recipients []string   `json:"recipients"`
	Script     string     `json:"script,omitempty"`
	Size       int        `json:"size"`
	Attempts   int        `json:"attempts"`
	NextTry    time.Time  `json:"next_try"`
	DoneAt     *time.Time `json:"done_at,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// LogPage is one page of a site's mail log and how many messages match in all.
type LogPage struct {
	Total   int        `json:"total"`
	Entries []LogEntry `json:"entries"`
}

// SummaryQuery asks for every site's counts since a time, or one site's when Site is set.
type SummaryQuery struct {
	Since time.Time `json:"since"`
	Site  string    `json:"site,omitempty"`
}

// SiteSummary counts one site's messages: those waiting now, Held of them by the owner's
// limits, and those sent and failed since the query's time.
type SiteSummary struct {
	Site    string `json:"site"`
	OwnerID int64  `json:"owner_id"`
	Queued  int    `json:"queued"`
	Held    int    `json:"held"`
	Sent    int    `json:"sent"`
	Failed  int    `json:"failed"`
}

// Summary is what the agent shows and alerts on: the counts of each site with messages, and
// the relay's state.
type Summary struct {
	Sites []SiteSummary `json:"sites"`
	Relay RelayState    `json:"relay"`
}

// rootRequest is a query from root, the agent: one of a log page or a summary.
type rootRequest struct {
	Log     *LogQuery     `json:"log,omitempty"`
	Summary *SummaryQuery `json:"summary,omitempty"`
}

type rootReply struct {
	Log     *LogPage `json:"log,omitempty"`
	Summary *Summary `json:"summary,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Log returns one page of a site's messages, newest first.
func (s *Store) Log(ctx context.Context, q LogQuery) (LogPage, error) {
	switch {
	case q.Site == "":
		return LogPage{}, errors.New("no site named")
	case q.Status != "" && q.Status != "queued" && q.Status != "sent" && q.Status != "failed":
		return LogPage{}, fmt.Errorf("unknown status %q", q.Status)
	case q.Offset < 0 || q.Limit < 0 || q.Limit > maxLogPage:
		return LogPage{}, fmt.Errorf("a page holds 1 to %d messages from a non-negative offset", maxLogPage)
	}
	if q.Limit == 0 {
		q.Limit = defaultLogPage
	}
	page := LogPage{Entries: []LogEntry{}}
	const match = ` FROM messages WHERE site = ? AND (? = '' OR status = ?)`
	if err := s.db.QueryRowContext(ctx, `SELECT count(*)`+match, q.Site, q.Status, q.Status).Scan(&page.Total); err != nil {
		return LogPage{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, queued_at, status, sender, recipients, script, size, attempts,
		next_try, done_at, reason`+match+` ORDER BY id DESC LIMIT ? OFFSET ?`, q.Site, q.Status, q.Status, q.Limit, q.Offset)
	if err != nil {
		return LogPage{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var e LogEntry
		var queued, next, rcpt string
		var done sql.NullString
		if err := rows.Scan(&e.ID, &queued, &e.Status, &e.Sender, &rcpt, &e.Script, &e.Size, &e.Attempts, &next, &done, &e.Reason); err != nil {
			return LogPage{}, err
		}
		e.Recipients = strings.Split(rcpt, ",")
		if e.QueuedAt, err = time.Parse(time.RFC3339Nano, queued); err != nil {
			return LogPage{}, err
		}
		if e.NextTry, err = time.Parse(time.RFC3339Nano, next); err != nil {
			return LogPage{}, err
		}
		if done.Valid {
			t, err := time.Parse(time.RFC3339Nano, done.String)
			if err != nil {
				return LogPage{}, err
			}
			e.DoneAt = &t
		}
		page.Entries = append(page.Entries, e)
	}
	return page, rows.Err()
}

// Summary counts each site's messages, or one site's: those waiting now and those sent and
// failed since since.
func (s *Store) Summary(ctx context.Context, q SummaryQuery) ([]SiteSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT site, owner_id,
		sum(status = 'queued'),
		sum(status = 'queued' AND reason LIKE ? || '%'),
		sum(status = 'sent' AND done_at >= ?),
		sum(status = 'failed' AND done_at >= ?)
		FROM messages WHERE ? = '' OR site = ? GROUP BY site, owner_id ORDER BY site`,
		limitReason, ts(q.Since), ts(q.Since), q.Site, q.Site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteSummary{}
	for rows.Next() {
		var c SiteSummary
		if err := rows.Scan(&c.Site, &c.OwnerID, &c.Queued, &c.Held, &c.Sent, &c.Failed); err != nil {
			return nil, err
		}
		if c.Queued+c.Sent+c.Failed > 0 {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// answerRoot serves one query from root, the agent, which shows sites their mail and raises
// alerts about it.
func (s *Server) answerRoot(ctx context.Context, c *net.UnixConn) {
	writeLine(c, greeting{Ready: true, Log: true})
	var req rootRequest
	if err := readLine(bufio.NewReader(io.LimitReader(c, maxRequestLine)), &req); err != nil {
		writeLine(c, rootReply{Error: "cannot read the query"})
		return
	}
	var rep rootReply
	switch {
	case req.Log != nil:
		page, err := s.Gateway.Store.Log(ctx, *req.Log)
		if err != nil {
			rep.Error = err.Error()
			break
		}
		rep.Log = &page
	case req.Summary != nil:
		sites, err := s.Gateway.Store.Summary(ctx, *req.Summary)
		if err != nil {
			rep.Error = err.Error()
			break
		}
		rep.Summary = &Summary{Sites: sites, Relay: s.Gateway.RelayState()}
	default:
		rep.Error = "no query"
	}
	writeLine(c, rep)
}

// askRoot sends one query to the gateway at socket as root and returns its answer.
func askRoot(ctx context.Context, socket string, req rootRequest) (rootReply, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return rootReply{}, fmt.Errorf("cannot reach the mail gateway: %w", err)
	}
	c := conn.(*net.UnixConn)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(connTimeout))
	r := bufio.NewReader(c)
	var g greeting
	if err := readLine(r, &g); err != nil {
		return rootReply{}, err
	}
	if !g.Log {
		return rootReply{}, errors.New("the mail gateway shows its log to root only")
	}
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return rootReply{}, err
	}
	var rep rootReply
	if err := readLine(r, &rep); err != nil {
		return rootReply{}, err
	}
	if rep.Error != "" {
		return rootReply{}, errors.New(rep.Error)
	}
	return rep, nil
}

// QueryLog asks the gateway at socket for one page of a site's mail log; only root may.
func QueryLog(ctx context.Context, socket string, q LogQuery) (LogPage, error) {
	rep, err := askRoot(ctx, socket, rootRequest{Log: &q})
	if err != nil {
		return LogPage{}, err
	}
	if rep.Log == nil {
		return LogPage{}, errors.New("the mail gateway sent no log")
	}
	return *rep.Log, nil
}

// QuerySummary asks the gateway at socket for its counts and the relay's state; only root may.
func QuerySummary(ctx context.Context, socket string, q SummaryQuery) (Summary, error) {
	rep, err := askRoot(ctx, socket, rootRequest{Summary: &q})
	if err != nil {
		return Summary{}, err
	}
	if rep.Summary == nil {
		return Summary{}, errors.New("the mail gateway sent no summary")
	}
	return *rep.Summary, nil
}
