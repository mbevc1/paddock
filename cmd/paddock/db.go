package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/mariadb"
)

// dbTimeout bounds one command; an upgrade of large system tables can take minutes.
const dbTimeout = 30 * time.Minute

var errDBUsage = errors.New(`usage: paddock db status
       paddock db restart [-yes]
       paddock db upgrade
       paddock db settings
       paddock db set [-restart] NAME VALUE|default
       paddock db slowlog`)

// runDB runs the database server commands of §18.5 as root against the agent.
func runDB(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if wantsHelp(args) {
		if err := groupHelp(stdout, errDBUsage, "Show the database server's health, restart it, or upgrade its system tables (§18), as root."); err != nil {
			return err
		}
		return flag.ErrHelp
	}
	if len(args) == 0 {
		return errDBUsage
	}
	var fs *flag.FlagSet
	yes, restart := new(bool), new(bool)
	switch args[0] {
	case "status":
		fs = newFlags("db status", "paddock db status", "Show MariaDB's health, load and each vhost's databases and connections.", stderr)
	case "restart":
		fs = newFlags("db restart", "paddock db restart [-yes]",
			"Restart MariaDB, or start it when stopped, and wait for it to answer. Without -yes it only says what it would do.", stderr)
		yes = fs.Bool("yes", false, "restart MariaDB")
	case "upgrade":
		fs = newFlags("db upgrade", "paddock db upgrade", "Run mariadb-upgrade when MariaDB's system tables are older than the server.", stderr)
	case "settings":
		fs = newFlags("db settings", "paddock db settings", "List the settings Paddock manages with their current and chosen values (§18.3).", stderr)
	case "slowlog":
		fs = newFlags("db slowlog", "paddock db slowlog", "Print the slow query log's last entries, newest first (§18.4).", stderr)
	case "set":
		fs = newFlags("db set", "paddock db set [-restart] NAME VALUE|default",
			"Set one of the settings db settings lists, at once and for MariaDB's next start. Sizes take M or G; default returns MariaDB's own value.", stderr)
		restart = fs.Bool("restart", false, "restart MariaDB afterwards, dropping every vhost's connections until it answers")
	default:
		return errDBUsage
	}
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args[1:]); err != nil {
		return err
	}
	want := 0
	if args[0] == "set" {
		want = 2
	}
	if fs.NArg() != want {
		return errDBUsage
	}
	var set ops.DBSetArgs
	if args[0] == "set" {
		v, err := cliSettingValue(fs.Arg(0), fs.Arg(1))
		if err != nil {
			return err
		}
		set = ops.DBSetArgs{Name: fs.Arg(0), Value: v}
	}
	if args[0] == "restart" && !*yes {
		_, err := fmt.Fprintln(stdout, "restart drops every vhost's database connections until MariaDB answers again. Run it again with -yes to go ahead.")
		if err != nil {
			return err
		}
		return errors.New("not restarted: -yes not given")
	}
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	switch args[0] {
	case "restart":
		var v ops.DBServerRestart
		if err := client.Await(ctx, "db.server.restart", nil, "", struct{}{}, &v); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "MariaDB %s answers again.\n", v.Version)
		return err
	case "slowlog":
		var v ops.DBSlowLog
		if err := client.Call(ctx, "db.server.slowlog", nil, "", struct{}{}, &v); err != nil {
			return err
		}
		_, err = io.WriteString(stdout, describeSlowLog(v))
		return err
	case "settings":
		var v ops.DBSettingsView
		if err := client.Call(ctx, "db.server.settings", nil, "", struct{}{}, &v); err != nil {
			return err
		}
		_, err = io.WriteString(stdout, describeDBSettings(v))
		return err
	case "set":
		if err := client.Call(ctx, "db.server.set", nil, "", set, nil); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "Set %s; MariaDB uses it now and after its next start.\n", set.Name); err != nil || !*restart {
			return err
		}
		var v ops.DBServerRestart
		if err := client.Await(ctx, "db.server.restart", nil, "", struct{}{}, &v); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Restarted; MariaDB %s answers again.\n", v.Version)
		return err
	case "upgrade":
		var v ops.DBServerUpgrade
		if err := client.Await(ctx, "db.server.upgrade", nil, "", struct{}{}, &v); err != nil {
			return err
		}
		if v.UpgradeNeeded {
			return errors.New("mariadb-upgrade ran, but MariaDB still asks for an upgrade; run it by hand to see why")
		}
		_, err = fmt.Fprintln(stdout, "MariaDB's system tables are current.")
		return err
	}
	var st ops.DBServerStatus
	if err := client.Call(ctx, "db.server.status", nil, "", struct{}{}, &st); err != nil {
		return err
	}
	_, err = io.WriteString(stdout, describeDBServer(st))
	return err
}

func describeDBServer(st ops.DBServerStatus) string {
	var s string
	switch {
	case st.Service == ops.UnitInactive:
		s = "MariaDB is stopped.\n"
	case !st.Reachable:
		s = fmt.Sprintf("MariaDB is %s but did not answer; see journalctl -u mariadb.\n", st.Service)
	default:
		s = fmt.Sprintf("MariaDB %s, up %s.\n", st.Version, (time.Duration(st.UptimeSeconds) * time.Second).String())
		if st.UpgradeNeeded {
			s += "Its system tables are older than the server: run mariadb-upgrade.\n"
		}
		s += fmt.Sprintf("Connections %d of %d, at most %d since start; %d threads running, %d slow queries.\n",
			st.Connections, st.MaxConnections, st.MaxUsed, st.ThreadsRunning, st.SlowQueries)
		s += fmt.Sprintf("Buffer pool %s; vhost databases %s; %s free of %s in %s.\n", mebibytes(st.BufferPoolBytes),
			mebibytes(st.DataBytes), mebibytes(st.Avail), mebibytes(st.Size), st.DataDir)
	}
	for _, v := range st.Vhosts {
		s += fmt.Sprintf("%s %s (%s): %d databases, %s, %d connections\n", v.VhostID, v.Primary, v.Owner, v.Databases,
			mebibytes(v.Bytes), v.Connections)
	}
	return s
}

// cliSettingValue reads VALUE for setting name: "default" resets it, and sizes take M or G.
func cliSettingValue(name, value string) (string, error) {
	st, err := mariadb.LookupSetting(name)
	if err != nil {
		return "", err
	}
	if value == "default" {
		return "", nil
	}
	if st.Kind != mariadb.KindBytes {
		return value, nil
	}
	shift := 0
	switch {
	case strings.HasSuffix(value, "G"):
		shift, value = 30, strings.TrimSuffix(value, "G")
	case strings.HasSuffix(value, "M"):
		shift, value = 20, strings.TrimSuffix(value, "M")
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64>>shift {
		return "", fmt.Errorf("%s is a whole number of bytes, or of M or G", name)
	}
	return strconv.FormatInt(n<<shift, 10), nil
}

func describeDBSettings(v ops.DBSettingsView) string {
	var b strings.Builder
	for _, st := range v.Settings {
		def, _ := mariadb.LookupSetting(st.Name)
		show := func(val string) string {
			f, err := strconv.ParseFloat(val, 64)
			if err != nil || st.Kind == mariadb.KindSwitch {
				return val
			}
			return def.Format(f)
		}
		cur := "unknown"
		if st.Current != "" {
			cur = show(st.Current)
		}
		fmt.Fprintf(&b, "%-24s %s", st.Name, cur)
		if st.Saved != "" {
			fmt.Fprintf(&b, " (set to %s here)", show(st.Saved))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Suggested buffer pool: %s, a quarter of %s of memory.\n", mebibytes(v.SuggestedBufferPool), mebibytes(v.RAMBytes))
	if v.Owner != "" {
		fmt.Fprintf(&b, "The DB users of %s could hold %d connections together.\n", v.Owner, v.OwnerConnections)
	}
	return b.String()
}

func describeSlowLog(v ops.DBSlowLog) string {
	var b strings.Builder
	if !v.Enabled {
		b.WriteString("The slow query log is off; turn it on with paddock db set slow_query_log ON.\n")
	}
	if len(v.Entries) == 0 {
		if v.Enabled {
			b.WriteString("No slow queries logged yet.\n")
		}
		return b.String()
	}
	fmt.Fprintf(&b, "The last %d entries of %s (%s), newest first:\n", len(v.Entries), v.File, mebibytes(v.Bytes))
	for _, q := range v.Entries {
		fmt.Fprintf(&b, "\n%s  %s", q.Time, q.User)
		if q.Schema != "" {
			fmt.Fprintf(&b, " on %s", q.Schema)
		}
		fmt.Fprintf(&b, ", %.2f s, %d rows sent, %d read\n%s\n", q.QuerySeconds, q.RowsSent, q.RowsExamined, q.Query)
	}
	return b.String()
}
