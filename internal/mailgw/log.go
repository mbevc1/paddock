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

type logReply struct {
	LogPage
	Error string `json:"error,omitempty"`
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

// answerLog serves one log query from root, the agent, which shows sites their mail.
func (s *Server) answerLog(ctx context.Context, c *net.UnixConn) {
	writeLine(c, greeting{Ready: true, Log: true})
	var q LogQuery
	if err := readLine(bufio.NewReader(io.LimitReader(c, maxRequestLine)), &q); err != nil {
		writeLine(c, logReply{Error: "cannot read the query"})
		return
	}
	page, err := s.Gateway.Store.Log(ctx, q)
	if err != nil {
		writeLine(c, logReply{Error: err.Error()})
		return
	}
	writeLine(c, logReply{LogPage: page})
}

// QueryLog asks the gateway at socket for one page of a site's mail log; only root may.
func QueryLog(ctx context.Context, socket string, q LogQuery) (LogPage, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return LogPage{}, fmt.Errorf("cannot reach the mail gateway: %w", err)
	}
	c := conn.(*net.UnixConn)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(connTimeout))
	r := bufio.NewReader(c)
	var g greeting
	if err := readLine(r, &g); err != nil {
		return LogPage{}, err
	}
	if !g.Log {
		return LogPage{}, errors.New("the mail gateway shows its log to root only")
	}
	b, _ := json.Marshal(q)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return LogPage{}, err
	}
	var rep logReply
	if err := readLine(r, &rep); err != nil {
		return LogPage{}, err
	}
	if rep.Error != "" {
		return LogPage{}, errors.New(rep.Error)
	}
	return rep.LogPage, nil
}
