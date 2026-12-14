package ops

import (
	"bytes"
	"context"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	defaultLogLines = 200
	maxLogLines     = 1000
	// maxLogBytes bounds what one read takes from the end of a log.
	maxLogBytes = 256 << 10
)

// logFiles maps the log names callers may ask for to files in the vhost's logs directory.
var logFiles = map[string]string{
	"access": "access.log",
	"error":  "error.log",
	"php":    "php-error.log",
	"fpm":    "php-fpm.log",
}

// VhostLogArgs are the arguments of vhost.log.tail. Lines defaults to 200.
type VhostLogArgs struct {
	VhostID string `json:"vhost_id"`
	Log     string `json:"log"`
	Lines   int    `json:"lines"`
}

// VhostLog is the end of one log; Truncated is true when the log holds earlier lines. Cursor
// is where vhost.log.follow picks up.
type VhostLog struct {
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated"`
	Cursor    string   `json:"cursor"`
}

// VhostLogFollowArgs are the arguments of vhost.log.follow: the log and the cursor that
// vhost.log.tail or the previous follow returned.
type VhostLogFollowArgs struct {
	VhostID string `json:"vhost_id"`
	Log     string `json:"log"`
	Cursor  string `json:"cursor"`
}

// LogFollow is what a log gained after a cursor, and the cursor after it. Rotated means the log
// was replaced or cut, so Lines start at its beginning; Skipped means more arrived than one read
// takes and the oldest of it was left out.
type LogFollow struct {
	Lines   []string `json:"lines"`
	Cursor  string   `json:"cursor"`
	Rotated bool     `json:"rotated,omitempty"`
	Skipped bool     `json:"skipped,omitempty"`
}

func fileCursor(p LogPos) string {
	return strconv.FormatUint(p.Inode, 10) + ":" + strconv.FormatInt(p.Offset, 10)
}

func parseFileCursor(c string) (LogPos, error) {
	ino, off, ok := strings.Cut(c, ":")
	i, err1 := strconv.ParseUint(ino, 10, 64)
	o, err2 := strconv.ParseInt(off, 10, 64)
	if !ok || err1 != nil || err2 != nil || o < 0 {
		return LogPos{}, api.Errorf(api.CodeInvalidArgument, "bad log cursor")
	}
	return LogPos{Inode: i, Offset: o}, nil
}

// logFile returns the file behind a log name callers may ask for.
func logFile(name string) (string, error) {
	file, ok := logFiles[name]
	if !ok {
		return "", api.Errorf(api.CodeInvalidArgument, "unknown log %q", name)
	}
	return file, nil
}

func registerLogs(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "vhost.log.tail", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostLogArgs](c)
		if err != nil {
			return nil, err
		}
		file, err := logFile(args.Log)
		if err != nil {
			return nil, err
		}
		lines := args.Lines
		if lines == 0 {
			lines = defaultLogLines
		}
		if lines < 1 || lines > maxLogLines {
			return nil, api.Errorf(api.CodeInvalidArgument, "lines must be between 1 and %d", maxLogLines)
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		data, cut, pos, err := h.FS.Tail(BaseWWW, sv.ID+"/logs/"+file, sv.UID, maxLogBytes)
		if err != nil {
			h.logger().Warn("reading a vhost log failed", "vhost", sv.ID, "log", file, "err", err)
			return nil, api.Errorf(api.CodeInvalidArgument, "%s cannot be read", file)
		}
		out, more := logLines(data, cut, lines)
		return VhostLog{Lines: out, Truncated: more, Cursor: fileCursor(pos)}, nil
	}})
	follow := func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostLogFollowArgs](c)
		if err != nil {
			return nil, err
		}
		file, err := logFile(args.Log)
		if err != nil {
			return nil, err
		}
		pos, err := parseFileCursor(args.Cursor)
		if err != nil {
			return nil, err
		}
		sv, err := loadSite(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		read, err := h.FS.ReadAfter(BaseWWW, sv.ID+"/logs/"+file, sv.UID, pos, maxLogBytes)
		if err != nil {
			return nil, api.Errorf(api.CodeInvalidArgument, "%s cannot be read", file)
		}
		out, more := logLines(read.Data, false, maxLogLines)
		return LogFollow{Lines: out, Cursor: fileCursor(read.Next), Rotated: read.Rotated, Skipped: read.Skipped || more}, nil
	}
	// A stream's first read is audited, so every stream leaves one entry; the reads after it are quiet.
	r.Register(agent.Op{Name: "vhost.log.follow.start", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: follow})
	r.Register(agent.Op{Name: "vhost.log.follow", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Quiet: true, Handler: follow})
}

// logLines returns the last n lines of data; the result is truncated when data was cut short
// or held more than n lines.
func logLines(data []byte, cut bool, n int) ([]string, bool) {
	data = bytes.TrimRight(data, "\n")
	if len(data) == 0 {
		return []string{}, cut
	}
	all := strings.Split(string(data), "\n")
	if len(all) > n {
		return all[len(all)-n:], true
	}
	return all, cut
}
