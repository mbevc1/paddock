package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	// slowLogMax is the size at which the agent empties the slow query log (§18.4).
	slowLogMax = 100 << 20
	// slowLogTail is how much of the log's end the page reads.
	slowLogTail     = 1 << 20
	slowLogEntries  = 50
	maxSlowLogQuery = 2000
	// SlowLogInterval is how often the agent checks the slow query log's size.
	SlowLogInterval = 10 * time.Minute
)

// SlowQuery is one slow query log entry: when it ran, the DB user and database, how long it
// ran and waited for locks, the rows it returned and read, and its statement.
type SlowQuery struct {
	Time         string  `json:"time,omitempty"`
	User         string  `json:"user"`
	Schema       string  `json:"schema,omitempty"`
	QuerySeconds float64 `json:"query_seconds"`
	LockSeconds  float64 `json:"lock_seconds"`
	RowsSent     int64   `json:"rows_sent"`
	RowsExamined int64   `json:"rows_examined"`
	Query        string  `json:"query"`
}

// DBSlowLog is the slow query log: whether it is on, its file and size, and its last
// entries, newest first.
type DBSlowLog struct {
	Enabled bool        `json:"enabled"`
	File    string      `json:"file,omitempty"`
	Bytes   int64       `json:"bytes"`
	Entries []SlowQuery `json:"entries"`
}

func registerDBSlowLog(r *agent.Registry, h *Host) {
	r.Register(agent.Op{Name: "db.server.slowlog", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return h.readSlowLog(ctx)
	}})
}

// slowLogFile asks MariaDB whether the slow query log is on and where it is. A relative file
// lies in the data directory, and the agent reads none outside it.
func (h *Host) slowLogFile(ctx context.Context) (bool, string, error) {
	rows, err := h.db().Query(ctx, "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('slow_query_log', 'slow_query_log_file', 'datadir');\n")
	if err != nil {
		return false, "", err
	}
	vals := map[string]string{}
	for _, r := range rows {
		if len(r) == 2 {
			vals[r[0]] = r[1]
		}
	}
	dir := path.Clean(vals["datadir"])
	file := vals["slow_query_log_file"]
	if !path.IsAbs(dir) || file == "" {
		return false, "", fmt.Errorf("MariaDB reports no data directory or slow log file")
	}
	if !path.IsAbs(file) {
		file = path.Join(dir, file)
	}
	file = path.Clean(file)
	if !strings.HasPrefix(file, dir+"/") {
		return false, "", fmt.Errorf("%w: the slow query log %s lies outside MariaDB's data directory %s", validate.ErrInvalid, file, dir)
	}
	return vals["slow_query_log"] == "ON", file, nil
}

// openLogFile opens a regular file for flag without following a link in its path.
func (h *Host) openLogFile(file string, flag int) (*os.File, os.FileInfo, error) {
	if err := h.FS.noLinksIn(path.Dir(file), false); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(h.FS.hostPath(file), flag|syscall.O_NOFOLLOW, 0) // #nosec G304 -- callers pass a fixed path or one checked to lie in MariaDB's data directory, and no link is followed.
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%w: %s is not a regular file", validate.ErrInvalid, file)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

func (h *Host) readSlowLog(ctx context.Context) (DBSlowLog, error) {
	enabled, file, err := h.slowLogFile(ctx)
	if errors.Is(err, validate.ErrInvalid) {
		return DBSlowLog{}, invalidArg(err)
	}
	if err != nil {
		return DBSlowLog{}, h.applyFailed("finding the slow query log", err)
	}
	v := DBSlowLog{Enabled: enabled, File: file, Entries: []SlowQuery{}}
	f, fi, err := h.openLogFile(file, os.O_RDONLY)
	if os.IsNotExist(err) {
		return v, nil
	}
	if err != nil {
		return DBSlowLog{}, h.applyFailed("opening the slow query log", err)
	}
	defer f.Close()
	v.Bytes = fi.Size()
	start := max(0, fi.Size()-slowLogTail)
	data, err := io.ReadAll(io.NewSectionReader(f, start, fi.Size()-start))
	if err != nil {
		return DBSlowLog{}, h.applyFailed("reading the slow query log", err)
	}
	if start > 0 {
		// The tail starts mid-entry; the first whole one follows a newline.
		if i := bytes.Index(data, []byte("\n# ")); i >= 0 {
			data = data[i+1:]
		}
	}
	entries := parseSlowLog(data)
	for i := len(entries) - 1; i >= 0 && len(v.Entries) < slowLogEntries; i-- {
		v.Entries = append(v.Entries, entries[i])
	}
	return v, nil
}

// parseSlowLog reads MariaDB's slow log format: "# Time:" when the time changes, then per
// entry "# User@Host:", "# Thread_id: ... Schema:", "# Query_time: ...", more comment lines,
// "SET timestamp=...;", an optional "use db;" and the statement.
func parseSlowLog(data []byte) []SlowQuery {
	var out []SlowQuery
	var cur *SlowQuery
	var lastTime string
	var query []string
	finish := func() {
		if cur == nil {
			return
		}
		q := strings.TrimSpace(strings.Join(query, "\n"))
		if len(q) > maxSlowLogQuery {
			q = strings.ToValidUTF8(q[:maxSlowLogQuery], "") + "..."
		}
		cur.Query = q
		out = append(out, *cur)
		cur, query = nil, nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), slowLogTail)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "# Time: "):
			finish()
			lastTime = slowLogTime(strings.TrimSpace(strings.TrimPrefix(line, "# Time: ")))
		case strings.HasPrefix(line, "# User@Host: "):
			finish()
			user, _, _ := strings.Cut(strings.TrimPrefix(line, "# User@Host: "), "[")
			cur = &SlowQuery{Time: lastTime, User: strings.TrimSpace(user)}
		case cur == nil:
		case strings.HasPrefix(line, "#"):
			fields := strings.Fields(strings.TrimPrefix(line, "#"))
			for i := 0; i+1 < len(fields); i += 2 {
				val := fields[i+1]
				switch fields[i] {
				case "Schema:":
					cur.Schema = val
				case "Query_time:":
					cur.QuerySeconds, _ = strconv.ParseFloat(val, 64)
				case "Lock_time:":
					cur.LockSeconds, _ = strconv.ParseFloat(val, 64)
				case "Rows_sent:":
					cur.RowsSent, _ = strconv.ParseInt(val, 10, 64)
				case "Rows_examined:":
					cur.RowsExamined, _ = strconv.ParseInt(val, 10, 64)
				}
			}
		case strings.HasPrefix(line, "SET timestamp="), strings.HasPrefix(line, "use ") && strings.HasSuffix(line, ";") && len(query) == 0:
		default:
			query = append(query, line)
		}
	}
	finish()
	return out
}

var shortTime = regexp.MustCompile(`^([0-9]{2})([0-9]{2})([0-9]{2}) +([0-9]{1,2}):([0-9]{2}):([0-9]{2})$`)

// slowLogTime writes MariaDB's "YYMMDD H:MM:SS" as "YYYY-MM-DD HH:MM:SS"; other forms stay.
func slowLogTime(s string) string {
	m := shortTime.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	return fmt.Sprintf("20%s-%s-%s %02s:%s:%s", m[1], m[2], m[3], m[4], m[5], m[6])
}

// trimSlowLog empties the slow query log once it passes slowLogMax. MariaDB appends to it, so
// it carries on writing at the start.
func (h *Host) trimSlowLog(ctx context.Context) error {
	_, file, err := h.slowLogFile(ctx)
	if err != nil {
		return err
	}
	f, fi, err := h.openLogFile(file, os.O_WRONLY)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if fi.Size() <= slowLogMax {
		return nil
	}
	h.logger().Info("emptying the slow query log", "file", file, "bytes", fi.Size())
	return f.Truncate(0)
}

// SlowLogLoop checks the slow query log's size every interval until ctx ends. A server that
// does not answer is skipped quietly; its status page says so.
func SlowLogLoop(ctx context.Context, h *Host, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if h.unitState(ctx, mariadbUnit) == UnitActive {
			if err := h.trimSlowLog(ctx); err != nil && ctx.Err() == nil {
				log.Warn("checking the slow query log failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
