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

const dbTimeout = time.Minute

var errDBUsage = errors.New("usage: paddock db status")

// runDB runs the database server commands of §18.5 as root against the agent.
func runDB(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if wantsHelp(args) {
		if err := groupHelp(stdout, errDBUsage, "Show the database server's health and load (§18), as root."); err != nil {
			return err
		}
		return flag.ErrHelp
	}
	if len(args) == 0 || args[0] != "status" {
		return errDBUsage
	}
	fs := newFlags("db status", "paddock db status", "Show MariaDB's health, load and each vhost's databases and connections.", stderr)
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errDBUsage
	}
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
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
