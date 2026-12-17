package mailgw

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
)

const (
	// maxRequestLine bounds the line of sendmail options.
	maxRequestLine = 64 << 10
	// connTimeout bounds one submission.
	connTimeout = time.Minute
)

// greeting is the gateway's first line, sent before it reads anything; reply its last.
type greeting struct {
	Ready bool `json:"ready,omitempty"`
	// Log says the gateway takes a log query, not a message: the caller is root.
	Log   bool   `json:"log,omitempty"`
	Error string `json:"error,omitempty"`
}

type request struct {
	Args []string `json:"args"`
}

type reply struct {
	ID    int64  `json:"id,omitempty"`
	Error string `json:"error,omitempty"`
}

// Server takes messages from sites on a Unix socket. It knows a site by the uid the kernel
// reports for the caller, and refuses any other uid before reading from it.
type Server struct {
	Gateway *Gateway
	// MaxPerUID bounds the connections one user holds at once.
	MaxPerUID int
	// Kick, when set, is nudged after a message is queued.
	Kick chan<- struct{}
	// PeerUID returns the caller's uid; nil asks the kernel (SO_PEERCRED).
	PeerUID func(*net.UnixConn) (uint32, error)

	mu     sync.Mutex
	active map[uint32]int
}

// Serve accepts connections until ctx ends, and then returns ctx's error.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go s.handle(ctx, c)
	}
}

func (s *Server) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(connTimeout))
	peer := s.PeerUID
	if peer == nil {
		peer = agent.PeerUID
	}
	uid, err := peer(c)
	if err != nil {
		return
	}
	if uid == 0 {
		s.answerRoot(ctx, c)
		return
	}
	cfg := s.Gateway.Config()
	site, ok := cfg.SiteByUID(uid)
	switch {
	case !ok:
		writeLine(c, greeting{Error: "this user may not send mail"})
		return
	case !site.Enabled:
		writeLine(c, greeting{Error: "mail is off for this site; an admin can turn it on"})
		return
	case !s.acquire(uid):
		writeLine(c, greeting{Error: "too many messages at once from this site"})
		return
	}
	defer s.release(uid)
	writeLine(c, greeting{Ready: true})

	id, err := s.receive(ctx, c, site, cfg)
	if err != nil {
		if !errors.Is(err, ErrRefused) {
			s.Gateway.log().Error("taking a message failed", "site", site.ID, "err", err)
			err = errors.New("the gateway could not take the message")
		}
		writeLine(c, reply{Error: strings.TrimPrefix(err.Error(), ErrRefused.Error()+": ")})
		return
	}
	writeLine(c, reply{ID: id})
	if s.Kick != nil {
		select {
		case s.Kick <- struct{}{}:
		default:
		}
	}
}

func (s *Server) receive(ctx context.Context, c *net.UnixConn, site Site, cfg Config) (int64, error) {
	r := bufio.NewReader(io.LimitReader(c, int64(maxRequestLine+cfg.Limits.MaxBytes+1)))
	line, err := r.ReadSlice('\n')
	if err != nil {
		return 0, refuse("no sendmail options before the message")
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return 0, refuse("cannot read the sendmail options")
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(cfg.Limits.MaxBytes)+1))
	if err != nil {
		return 0, err
	}
	m, err := Prepare(site, req.Args, data, cfg.Limits, s.Gateway.Now())
	if err != nil {
		return 0, err
	}
	if cfg.MaxQueued > 0 {
		n, err := s.Gateway.Store.QueuedFor(ctx, site.ID)
		if err != nil {
			return 0, err
		}
		if n >= cfg.MaxQueued {
			return 0, refuse("%d of the site's messages are already waiting; try again later", n)
		}
	}
	return s.Gateway.Store.Enqueue(ctx, site, m, s.Gateway.Now())
}

func (s *Server) acquire(uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.active = map[uint32]int{}
	}
	if s.MaxPerUID > 0 && s.active[uid] >= s.MaxPerUID {
		return false
	}
	s.active[uid]++
	return true
}

func (s *Server) release(uid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[uid]--; s.active[uid] <= 0 {
		delete(s.active, uid)
	}
}

func writeLine(w io.Writer, v any) {
	b, _ := json.Marshal(v)
	_, _ = w.Write(append(b, '\n'))
}

// Submit hands a message to the gateway at socket, with the options sendmail was run with,
// and returns its queue ID.
func Submit(ctx context.Context, socket string, args []string, data io.Reader) (int64, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return 0, fmt.Errorf("cannot reach the mail gateway: %w", err)
	}
	c := conn.(*net.UnixConn)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(connTimeout))
	r := bufio.NewReader(c)
	var g greeting
	if err := readLine(r, &g); err != nil {
		return 0, err
	}
	if !g.Ready {
		return 0, errors.New(g.Error)
	}
	if g.Log {
		return 0, errors.New("root sends no mail through the gateway")
	}
	if args == nil {
		args = []string{}
	}
	req, _ := json.Marshal(request{Args: args})
	if _, err := c.Write(append(req, '\n')); err != nil {
		return 0, err
	}
	// A refused message closes the connection early; its reason is still there to read.
	_, copyErr := io.Copy(c, data)
	_ = c.CloseWrite()
	var rep reply
	if err := readLine(r, &rep); err != nil {
		if copyErr != nil {
			return 0, copyErr
		}
		return 0, err
	}
	if rep.Error != "" {
		return 0, errors.New(rep.Error)
	}
	return rep.ID, nil
}

func readLine(r *bufio.Reader, v any) error {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("no answer from the mail gateway: %w", err)
	}
	return json.Unmarshal(line, v)
}
