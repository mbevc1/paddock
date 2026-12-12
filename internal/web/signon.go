package web

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

const (
	// signonTTL is how long a phpMyAdmin sign-in token stays redeemable.
	signonTTL = 30 * time.Second
	// signonIO bounds one redemption over the socket.
	signonIO = 5 * time.Second
	// tokenLen is a token's length: 32 random bytes in unpadded base64url.
	tokenLen = 43
)

type signon struct {
	user, password string
	expires        time.Time
}

// signons holds sign-in tokens that phpMyAdmin redeems once, within signonTTL, for the
// account the agent created. They live only in memory: a restarted panel forgets them.
type signons struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]signon
}

func newSignons(now func() time.Time) *signons {
	return &signons{now: now, m: map[string]signon{}}
}

func (s *signons) add(l ops.PMALogin) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for t, v := range s.m {
		if !now.Before(v.expires) {
			delete(s.m, t)
		}
	}
	s.m[token] = signon{user: l.User, password: l.Password, expires: now.Add(signonTTL)}
	return token, nil
}

func (s *signons) redeem(token string) (signon, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[token]
	delete(s.m, token)
	return v, ok && s.now().Before(v.expires)
}

// ListenSignon listens on the sign-on socket at path, replacing a stale socket. The socket is
// open to all; its directory admits only the phpMyAdmin site's group, and ServeSignon checks
// each peer's UID.
func ListenSignon(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- the directory limits who may connect.
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// ServeSignon answers phpMyAdmin's sign-on script on ln until ctx ends. It talks only to
// processes running as uid, reads one token per connection, and answers with the account's
// user and password, or with {} for an unknown, used or expired token.
func (s *Server) ServeSignon(ctx context.Context, ln *net.UnixListener, uid uint32) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.AcceptUnix()
		switch {
		case err == nil:
			go s.answerSignon(conn, uid)
		case errors.Is(err, net.ErrClosed):
			return nil
		default:
			return err
		}
	}
}

func (s *Server) answerSignon(conn *net.UnixConn, uid uint32) {
	defer conn.Close()
	peer, err := agent.PeerUID(conn)
	if err != nil || peer != uid {
		s.log.Warn("refused a sign-on connection", "uid", peer, "err", err)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(signonIO))
	line, err := bufio.NewReaderSize(conn, 64).ReadSlice('\n')
	if err != nil || len(line) != tokenLen+1 {
		return
	}
	reply := map[string]string{}
	if v, ok := s.signons.redeem(string(line[:tokenLen])); ok {
		reply["user"], reply["password"] = v.user, v.password
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

// PMAGoData is the page that hands a sign-in token to phpMyAdmin.
type PMAGoData struct {
	Hostname string
	Token    string
	VhostID  string
}

func (s *Server) openPMA(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var l ops.PMALogin
	if err := s.agentCall(r, "pma.login", ops.VhostIDArgs{VhostID: id}, &l); err != nil {
		s.agentFailed(w, r, "/vhosts/"+id, err)
		return
	}
	token, err := s.signons.add(l)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// The page posts the token to phpMyAdmin's host, whose sign-on script takes it only with the
	// panel's Origin. Under the panel's same-origin policy browsers send Origin: null on a post to
	// another host; strict-origin sends the origin, and as Referer no more than that.
	w.Header().Set("Referrer-Policy", "strict-origin")
	s.render(w, r, http.StatusOK, "pma_go.html", Page{Title: "Opening phpMyAdmin", Data: PMAGoData{Hostname: l.Hostname, Token: token, VhostID: id}})
}
