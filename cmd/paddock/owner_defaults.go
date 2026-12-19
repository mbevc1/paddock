package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

const ownerDefaultsTimeout = 30 * time.Second

var errOwnerDefaultsUsage = errors.New("usage: paddock owner-defaults [set NAME VALUE] [-socket PATH]")

// ownerDefaultNames lists the limits in the order they are shown.
var ownerDefaultNames = []string{"max_vhosts", "disk_mb", "max_databases", "max_db_users", "max_access_accounts", "php_versions",
	"memory_max_mb", "cpu_quota_pct", "tasks_max", "pm_max_children", "max_user_connections", "max_cron_jobs",
	"max_mail_per_hour", "max_mail_per_day", "max_collaborators"}

func runOwnerDefaults(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("owner-defaults", "paddock owner-defaults [set NAME VALUE]",
		"Show the limits a new owner starts with, or change one, as root. Owners that exist keep their limits. "+
			"php_versions takes a comma-separated list, or all.", stderr)
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	op, in := "owner.defaults.get", any(struct{}{})
	switch {
	case fs.NArg() == 0:
	case fs.NArg() == 3 && fs.Arg(0) == "set":
		set, err := ownerDefaultArg(fs.Arg(1), fs.Arg(2))
		if err != nil {
			return err
		}
		op, in = "owner.defaults.set", set
	default:
		return errOwnerDefaultsUsage
	}
	ctx, cancel := context.WithTimeout(ctx, ownerDefaultsTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	var l ops.LimitsView
	if err := client.Call(ctx, op, nil, "", in, &l); err != nil {
		return err
	}
	php := "all installed"
	if len(l.PHPVersions) > 0 {
		php = strings.Join(l.PHPVersions, ",")
	}
	values := map[string]string{"max_vhosts": strconv.Itoa(l.MaxVhosts), "disk_mb": strconv.Itoa(l.DiskMB),
		"max_databases": strconv.Itoa(l.MaxDatabases), "max_db_users": strconv.Itoa(l.MaxDBUsers),
		"max_access_accounts": strconv.Itoa(l.MaxAccessAccounts), "php_versions": php,
		"memory_max_mb": strconv.Itoa(l.MemoryMaxMB), "cpu_quota_pct": strconv.Itoa(l.CPUQuotaPct),
		"tasks_max": strconv.Itoa(l.TasksMax), "pm_max_children": strconv.Itoa(l.PMMaxChildren),
		"max_user_connections": strconv.Itoa(l.MaxUserConnections), "max_cron_jobs": strconv.Itoa(l.MaxCronJobs),
		"max_mail_per_hour": strconv.Itoa(l.MaxMailPerHour), "max_mail_per_day": strconv.Itoa(l.MaxMailPerDay),
		"max_collaborators": strconv.Itoa(l.MaxCollaborators)}
	for _, name := range ownerDefaultNames {
		if _, err := fmt.Fprintf(stdout, "%-22s%s\n", name, values[name]); err != nil {
			return err
		}
	}
	return nil
}

// ownerDefaultArg turns one NAME VALUE pair into the change to send; the agent checks ranges.
func ownerDefaultArg(name, value string) (ops.LimitsArgs, error) {
	var a ops.LimitsArgs
	if name == "php_versions" {
		versions := []string{}
		if value != "all" {
			for v := range strings.SplitSeq(value, ",") {
				if v = strings.TrimSpace(v); v == "" {
					return a, errors.New("php_versions takes versions separated by commas, or all")
				}
				versions = append(versions, v)
			}
		}
		a.PHPVersions = &versions
		return a, nil
	}
	ints := map[string]**int{"max_vhosts": &a.MaxVhosts, "disk_mb": &a.DiskMB, "max_databases": &a.MaxDatabases,
		"max_db_users": &a.MaxDBUsers, "max_access_accounts": &a.MaxAccessAccounts, "memory_max_mb": &a.MemoryMaxMB,
		"cpu_quota_pct": &a.CPUQuotaPct, "tasks_max": &a.TasksMax, "pm_max_children": &a.PMMaxChildren,
		"max_user_connections": &a.MaxUserConnections, "max_cron_jobs": &a.MaxCronJobs,
		"max_mail_per_hour": &a.MaxMailPerHour, "max_mail_per_day": &a.MaxMailPerDay, "max_collaborators": &a.MaxCollaborators}
	dst, ok := ints[name]
	if !ok {
		return a, fmt.Errorf("%q is not a limit; the limits are %s", name, strings.Join(ownerDefaultNames, ", "))
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 {
		return a, fmt.Errorf("%s takes a whole number", name)
	}
	*dst = &n
	return a, nil
}
