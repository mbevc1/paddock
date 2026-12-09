package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/web/store"
)

const (
	// followInterval is how often a followed log is read again.
	followInterval = 2 * time.Second
	// followMax ends a follow stream; the page offers to follow again.
	followMax = 15 * time.Minute
	// maxFollows bounds one user's open follow streams, each of which reads through the agent.
	maxFollows = 4
)

// follows counts each user's open follow streams.
type follows struct {
	mu   sync.Mutex
	open map[int64]int
}

func (f *follows) take(user int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open == nil {
		f.open = map[int64]int{}
	}
	if f.open[user] >= maxFollows {
		return false
	}
	f.open[user]++
	return true
}

func (f *follows) give(user int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open[user]--; f.open[user] <= 0 {
		delete(f.open, user)
	}
}

type followEvent struct {
	Lines   []string `json:"lines"`
	Rotated bool     `json:"rotated,omitempty"`
	Skipped bool     `json:"skipped,omitempty"`
}

// followStream sends a log's new lines as Server-Sent Events, reading them with read at once and
// then every s.followEvery from cursor on; the first read of each stream goes through the audited
// start operation. Each event's ID is the cursor after it, so a browser that
// reconnects resumes where it left off. The stream ends with an "end" event after s.followFor or
// once the session is gone, and with a "failed" event when a read fails.
func (s *Server) followStream(w http.ResponseWriter, r *http.Request, cursor string, read func(ctx context.Context, cursor string, first bool) (ops.LogFollow, error)) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	id := identityFrom(r)
	if !s.follows.take(id.User.ID) {
		http.Error(w, "too many logs followed at once", http.StatusTooManyRequests)
		return
	}
	defer s.follows.give(id.User.ID)
	if last := r.Header.Get("Last-Event-ID"); last != "" {
		cursor = last
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	send := func(event, id string, data any) bool {
		b, err := json.Marshal(data)
		if err != nil {
			return false
		}
		if id != "" {
			_, err = fmt.Fprintf(w, "id: %s\n", id)
		}
		if err == nil {
			_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		}
		flusher.Flush()
		return err == nil
	}
	// poll reads once and sends what it found; false ends the stream.
	poll := func(first bool) bool {
		if _, err := s.store.GetSession(r.Context(), id.Session.TokenHash); errors.Is(err, store.ErrNotFound) {
			send("end", "", "Signed out.")
			return false
		} else if err != nil {
			return false
		}
		got, err := read(r.Context(), cursor, first)
		if err != nil {
			send("failed", "", agentMessage(err))
			return false
		}
		cursor = got.Cursor
		if len(got.Lines) == 0 && !got.Rotated && !got.Skipped {
			return true
		}
		return send("lines", cursor, followEvent{Lines: got.Lines, Rotated: got.Rotated, Skipped: got.Skipped})
	}
	if !poll(true) {
		return
	}
	tick := time.NewTicker(s.followEvery)
	defer tick.Stop()
	keep := time.NewTicker(sseKeepAlive)
	defer keep.Stop()
	end := time.NewTimer(s.followFor)
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-end.C:
			send("end", "", fmt.Sprintf("Stopped following after %d minutes.", int(followMax.Minutes())))
			return
		case <-keep.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-tick.C:
			if !poll(false) {
				return
			}
		}
	}
}

// followOp names the audited start operation for a stream's first read, else the quiet one.
func followOp(op string, first bool) string {
	if first {
		return op + ".start"
	}
	return op
}

func (s *Server) vhostLogStream(w http.ResponseWriter, r *http.Request) {
	log := r.URL.Query().Get("log")
	if !validLogChoice(log) {
		http.NotFound(w, r)
		return
	}
	vhost := r.PathValue("id")
	s.followStream(w, r, r.URL.Query().Get("cursor"), func(ctx context.Context, cursor string, first bool) (ops.LogFollow, error) {
		var got ops.LogFollow
		err := s.agentCall(r.WithContext(ctx), followOp("vhost.log.follow", first), ops.VhostLogFollowArgs{VhostID: vhost, Log: log, Cursor: cursor}, &got)
		return got, err
	})
}

func (s *Server) cronLogStream(w http.ResponseWriter, r *http.Request) {
	ref, ok := cronRef(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.followStream(w, r, r.URL.Query().Get("cursor"), func(ctx context.Context, cursor string, first bool) (ops.LogFollow, error) {
		var got ops.LogFollow
		err := s.agentCall(r.WithContext(ctx), followOp("cron.log.follow", first), ops.CronLogFollowArgs{CronJobRef: ref, Cursor: cursor}, &got)
		return got, err
	})
}

func (s *Server) databaseLogStream(w http.ResponseWriter, r *http.Request) {
	s.followStream(w, r, r.URL.Query().Get("cursor"), func(ctx context.Context, cursor string, first bool) (ops.LogFollow, error) {
		var got ops.LogFollow
		err := s.adminCall(r.WithContext(ctx), followOp("db.server.log.follow", first), ops.DBLogFollowArgs{Cursor: cursor}, &got)
		return got, err
	})
}
