package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

// dbTimeout bounds one command; an upgrade of large system tables can take minutes.
const dbTimeout = 30 * time.Minute

var errDBUsage = errors.New(`usage: paddock db status
       paddock db restart [-yes]
       paddock db upgrade`)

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
	yes := new(bool)
	switch args[0] {
	case "status":
		fs = newFlags("db status", "paddock db status", "Show MariaDB's health, load and each vhost's databases and connections.", stderr)
	case "restart":
		fs = newFlags("db restart", "paddock db restart [-yes]",
			"Restart MariaDB, or start it when stopped, and wait for it to answer. Without -yes it only says what it would do.", stderr)
		yes = fs.Bool("yes", false, "restart MariaDB")
	case "upgrade":
		fs = newFlags("db upgrade", "paddock db upgrade", "Run mariadb-upgrade when MariaDB's system tables are older than the server.", stderr)
	default:
		return errDBUsage
	}
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errDBUsage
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
