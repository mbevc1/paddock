package ops

import (
	"bytes"
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const (
	mariadbUnit = "mariadb.service"
	dbLogRows   = 100
)

// DBServerStatus is what the database page shows (§18.1). Reachable is false when the
// service runs but did not answer, or is stopped; the figures from MariaDB are then zero.
// BufferPoolHitPct is -1 before InnoDB has read anything.
type DBServerStatus struct {
	Version         string        `json:"version,omitempty"`
	Service         UnitState     `json:"service"`
	Reachable       bool          `json:"reachable"`
	UpgradeNeeded   bool          `json:"upgrade_needed"`
	UptimeSeconds   int64         `json:"uptime_seconds"`
	DataDir         string        `json:"data_dir"`
	DataBytes       int64         `json:"data_bytes"`
	Avail           uint64        `json:"avail"`
	Size            uint64        `json:"size"`
	Connections     int64         `json:"connections"`
	MaxConnections  int64         `json:"max_connections"`
	MaxUsed         int64         `json:"max_used"`
	ThreadsRunning  int64         `json:"threads_running"`
	Queries         int64         `json:"queries"`
	SlowQueries     int64         `json:"slow_queries"`
	AbortedConnects int64         `json:"aborted_connects"`
	BufferPoolBytes int64         `json:"buffer_pool_bytes"`
	BufferPoolHit   float64       `json:"buffer_pool_hit_pct"`
	BindAddress     string        `json:"bind_address,omitempty"`
	EventScheduler  string        `json:"event_scheduler,omitempty"`
	Vhosts          []DBVhostLoad `json:"vhosts"`
}

// DBVhostLoad is one vhost's share of the database server: its databases' count and size, and
// its DB users' open connections with the longest one's seconds in its current state.
type DBVhostLoad struct {
	VhostID        string `json:"vhost_id"`
	Primary        string `json:"primary"`
	OwnerID        int64  `json:"owner_id"`
	Owner          string `json:"owner"`
	Databases      int    `json:"databases"`
	Bytes          int64  `json:"bytes"`
	Connections    int    `json:"connections"`
	LongestSeconds int64  `json:"longest_seconds"`
}

// DBServerLog is the end of the database server's journal and of its error log. ErrorLogRead
// is false when the error log could not be read; a missing one reads as no lines.
type DBServerLog struct {
	Lines        []string `json:"lines"`
	ErrorLogFile string   `json:"error_log_file,omitempty"`
	ErrorLog     []string `json:"error_log,omitempty"`
	ErrorLogRead bool     `json:"error_log_read,omitempty"`
	// ErrorLogCursor is where db.server.log.follow picks up.
	ErrorLogCursor string `json:"error_log_cursor,omitempty"`
}

// DBLogFollowArgs are the arguments of db.server.log.follow: the cursor db.server.log or the
// previous follow returned.
type DBLogFollowArgs struct {
	Cursor string `json:"cursor"`
}

const defaultDataDir = "/var/lib/mysql"

func registerDBServer(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "db.server.status", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return dbServerStatus(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "db.server.log", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		lines, err := h.journal(ctx, mariadbUnit, dbLogRows)
		if err != nil {
			return nil, h.applyFailed("reading MariaDB's journal", err)
		}
		out := DBServerLog{Lines: lines, ErrorLogFile: h.Platform.MariaDBErrorLog}
		if out.ErrorLogFile != "" {
			if out.ErrorLog, out.ErrorLogCursor, err = h.errorLogTail(dbLogRows); err != nil {
				h.logger().Warn("reading MariaDB's error log failed", "file", out.ErrorLogFile, "err", err)
			} else {
				out.ErrorLogRead = true
			}
		}
		return out, nil
	}})
	follow := func(_ context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBLogFollowArgs](c)
		if err != nil {
			return nil, err
		}
		pos, err := parseFileCursor(args.Cursor)
		if err != nil {
			return nil, err
		}
		base, rel := h.errorLogPath()
		read, err := h.FS.ReadAfter(base, rel, DirOwner, pos, maxLogBytes)
		if err != nil {
			h.logger().Warn("following MariaDB's error log failed", "err", err)
			return nil, api.Errorf(api.CodeInvalidArgument, "MariaDB's error log cannot be read")
		}
		out, more := logLines(read.Data, false, maxLogLines)
		return LogFollow{Lines: cutLines(out), Cursor: fileCursor(read.Next), Rotated: read.Rotated, Skipped: read.Skipped || more}, nil
	}
	// A stream's first read is audited, so every stream leaves one entry; the reads after it are quiet.
	r.Register(agent.Op{Name: "db.server.log.follow.start", Class: agent.ClassAdmin, Handler: follow})
	r.Register(agent.Op{Name: "db.server.log.follow", Class: agent.ClassAdmin, Quiet: true, Handler: follow})
	registerDBServerActions(r, h)
	registerDBSettings(r, store, h)
	registerDBSlowLog(r, h)
	registerDBListen(r, store, h)
	registerDBRemote(r, store, h)
}

func dbServerStatus(ctx context.Context, store *state.Store, h *Host) (DBServerStatus, error) {
	st := DBServerStatus{Service: h.unitState(ctx, mariadbUnit), DataDir: defaultDataDir, BufferPoolHit: -1, Vhosts: []DBVhostLoad{}}
	loads, err := vhostLoads(ctx, store)
	if err != nil {
		return DBServerStatus{}, err
	}
	if st.Service == UnitActive {
		if err := h.readServer(ctx, &st, loads); err != nil {
			h.logger().Warn("reading MariaDB's status failed", "err", err)
		} else {
			st.Reachable = true
		}
	}
	st.Avail, st.Size = h.spaceNear(st.DataDir)
	for _, l := range loads {
		st.Vhosts = append(st.Vhosts, *l)
	}
	slices.SortFunc(st.Vhosts, func(a, b DBVhostLoad) int { return strings.Compare(a.VhostID, b.VhostID) })
	return st, nil
}

// vhostLoads lists the active and suspended vhosts with their primary domain and owner.
func vhostLoads(ctx context.Context, store *state.Store) (map[string]*DBVhostLoad, error) {
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return nil, err
	}
	vhosts, err := store.ListVhosts(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := map[string]*DBVhostLoad{}
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended || sv.IsRedirect() {
			continue
		}
		vv, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		l := &DBVhostLoad{VhostID: sv.ID, Primary: vv.Primary, OwnerID: sv.OwnerID}
		if i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.ID == sv.OwnerID }); i >= 0 {
			l.Owner = owners[i].Name
		}
		out[sv.ID] = l
	}
	return out, nil
}

// readServer fills st from MariaDB and adds each vhost's databases and connections to loads.
// Databases and users of vhosts Paddock does not list are left out.
func (h *Host) readServer(ctx context.Context, st *DBServerStatus, loads map[string]*DBVhostLoad) error {
	db := h.db()
	v, err := db.Version(ctx)
	if err != nil {
		return err
	}
	st.Version = v
	if st.UpgradeNeeded, err = db.UpgradeNeeded(ctx); err != nil {
		return err
	}
	rows, err := db.Query(ctx, mariadb.ServerValues())
	if err != nil {
		return err
	}
	vals := map[string]string{}
	for _, r := range rows {
		if len(r) == 2 {
			vals[r[0]] = r[1]
		}
	}
	num := func(name string) int64 {
		n, _ := strconv.ParseInt(vals[name], 10, 64)
		return n
	}
	st.UptimeSeconds, st.Connections, st.MaxUsed = num("Uptime"), num("Threads_connected"), num("Max_used_connections")
	st.ThreadsRunning, st.Queries, st.SlowQueries = num("Threads_running"), num("Questions"), num("Slow_queries")
	st.AbortedConnects, st.MaxConnections, st.BufferPoolBytes = num("Aborted_connects"), num("max_connections"), num("innodb_buffer_pool_size")
	if reqs := num("Innodb_buffer_pool_read_requests"); reqs > 0 {
		st.BufferPoolHit = 100 * (1 - float64(num("Innodb_buffer_pool_reads"))/float64(reqs))
	}
	st.BindAddress, st.EventScheduler = vals["bind_address"], vals["event_scheduler"]
	if d := strings.TrimSuffix(vals["datadir"], "/"); strings.HasPrefix(d, "/") {
		st.DataDir = d
	}

	if rows, err = db.Query(ctx, mariadb.VhostDatabaseUsage()); err != nil {
		return err
	}
	for _, r := range rows {
		if len(r) != 2 || len(r[0]) < 6 {
			continue
		}
		n, _ := strconv.ParseInt(r[1], 10, 64)
		st.DataBytes += n
		if l := loads[r[0][:6]]; l != nil {
			l.Databases++
			l.Bytes += n
		}
	}
	if rows, err = db.Query(ctx, mariadb.VhostConnections()); err != nil {
		return err
	}
	for _, r := range rows {
		if len(r) != 3 || len(r[0]) < 6 {
			continue
		}
		if l := loads[r[0][:6]]; l != nil {
			n, _ := strconv.Atoi(r[1])
			secs, _ := strconv.ParseInt(r[2], 10, 64)
			l.Connections += n
			l.LongestSeconds = max(l.LongestSeconds, secs)
		}
	}
	return nil
}

// errorLogPath splits the platform's MariaDB error log into its folder and name.
func (h *Host) errorLogPath() (base, rel string) {
	return path.Dir(h.Platform.MariaDBErrorLog), path.Base(h.Platform.MariaDBErrorLog)
}

// errorLogTail returns the last rows lines of MariaDB's error log, each cut to maxLogLine
// bytes, and the cursor after them; none when the log does not exist.
func (h *Host) errorLogTail(rows int) ([]string, string, error) {
	base, rel := h.errorLogPath()
	data, cut, pos, err := h.FS.Tail(base, rel, DirOwner, maxLogBytes)
	if err != nil {
		return nil, "", err
	}
	lines, _ := logLines(data, cut, rows)
	return cutLines(lines), fileCursor(pos), nil
}

// cutLines cuts each line to maxLogLine bytes.
func cutLines(lines []string) []string {
	for i, l := range lines {
		if len(l) > maxLogLine {
			lines[i] = strings.ToValidUTF8(l[:maxLogLine], "") + "..."
		}
	}
	return lines
}

// journal returns the last rows lines of unit's journal, each cut to maxLogLine bytes.
func (h *Host) journal(ctx context.Context, unit string, rows int) ([]string, error) {
	lines, _, err := h.journalAfter(ctx, unit, "", rows)
	return lines, err
}

// journalCursor matches the cursors journalctl --show-cursor prints, such as
// "s=0123abcd;i=3;b=...;m=f4243;t=644cdabe28ec0;x=dc771fd2".
var journalCursor = regexp.MustCompile(`^[a-z]=[0-9a-f]{1,64}(;[a-z]=[0-9a-f]{1,64}){0,9}$`)

// journalAfter returns up to rows lines of unit's journal, each cut to maxLogLine bytes, and the
// cursor after the last of them: the newest lines when after is empty, else the first lines after
// that cursor. With nothing new the cursor stays after.
func (h *Host) journalAfter(ctx context.Context, unit, after string, rows int) ([]string, string, error) {
	argv := []string{journalctl, "--unit=" + unit, "--lines=" + strconv.Itoa(rows), "--no-pager",
		"--output=short-iso", "--quiet", "--show-cursor"}
	if after != "" {
		if !journalCursor.MatchString(after) {
			return nil, "", api.Errorf(api.CodeInvalidArgument, "bad log cursor")
		}
		argv = append(argv, "--after-cursor="+after)
	}
	res, err := h.Run.Run(ctx, argv, system.Opts{})
	if err != nil {
		// systemd 252 (EL9) exits 1 without a message when --show-cursor finds no entry, which
		// means the unit has no journal yet.
		var exitErr *system.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode == 1 && strings.TrimSpace(exitErr.Stderr) == "" && len(bytes.TrimSpace(res.Stdout)) == 0 {
			return []string{}, after, nil
		}
		return nil, "", err
	}
	lines, cursor := []string{}, after
	for _, l := range strings.Split(strings.TrimRight(string(res.Stdout), "\n"), "\n") {
		if c, ok := strings.CutPrefix(l, "-- cursor: "); ok {
			if journalCursor.MatchString(c) {
				cursor = c
			}
			continue
		}
		if l == "" {
			continue
		}
		if len(l) > maxLogLine {
			l = strings.ToValidUTF8(l[:maxLogLine], "") + "..."
		}
		lines = append(lines, l)
	}
	return lines, cursor, nil
}

// DBServerRestart is what db.server.restart did: the version that answered afterwards.
type DBServerRestart struct {
	Version string `json:"version"`
}

// DBServerUpgrade is what db.server.upgrade left: whether MariaDB still asks for one.
type DBServerUpgrade struct {
	UpgradeNeeded bool `json:"upgrade_needed"`
}

// restartWait bounds how long db.server.restart waits for MariaDB to answer again.
const restartWait = time.Minute

func registerDBServerActions(r *agent.Registry, h *Host) {
	r.Register(agent.Op{Name: "db.server.restart", Class: agent.ClassAdmin, Root: true, Long: true,
		Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
			if err := h.run(ctx, systemctl, "restart", mariadbUnit); err != nil {
				return nil, h.applyFailed("restarting MariaDB", err)
			}
			v, err := h.waitForDB(ctx)
			if err != nil {
				return nil, h.applyFailed("waiting for MariaDB to answer after its restart", err)
			}
			return DBServerRestart{Version: v}, nil
		}})
	r.Register(agent.Op{Name: "db.server.upgrade", Class: agent.ClassAdmin, Root: true, Long: true,
		Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
			db := h.db()
			needed, err := db.UpgradeNeeded(ctx)
			if err != nil {
				return nil, h.applyFailed("checking MariaDB's system tables", err)
			}
			if !needed {
				return nil, api.Errorf(api.CodeConflict, "MariaDB's system tables are already current")
			}
			if err := db.Upgrade(ctx); err != nil {
				return nil, h.applyFailed("running mariadb-upgrade", err)
			}
			if needed, err = db.UpgradeNeeded(ctx); err != nil {
				return nil, h.applyFailed("checking MariaDB's system tables", err)
			}
			return DBServerUpgrade{UpgradeNeeded: needed}, nil
		}})
}

// waitForDB asks MariaDB for its version once a second until it answers or restartWait passes.
func (h *Host) waitForDB(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, restartWait)
	defer cancel()
	for {
		v, err := h.db().Version(ctx)
		if err == nil {
			return v, nil
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(time.Second):
		}
	}
}
