package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

// backupTimeout bounds one CLI backup: the helper and each dump stop after dumpTimeout.
const backupTimeout = 12 * time.Hour

var errBackupUsage = errors.New(`usage: paddock backup location [-floor PERCENT] [PATH]
       paddock backup run VHOST | library-OWNER_ACCOUNT | server | -plan NAME
       paddock backup list [VHOST | library-OWNER_ACCOUNT | server]
       paddock backup restore VHOST BACKUP -files public|private|all | -db DATABASE
       paddock backup restore library-OWNER_ACCOUNT BACKUP
       paddock backup plan list
       paddock backup plan add NAME -schedule SCHEDULE [-keep N] [-owners A,B | -vhosts V1,V2] [-files=false] [-databases=false] [-server] [-disabled]
       paddock backup plan edit NAME [the flags of add to change]
       paddock backup plan remove NAME
       paddock backup restore-server [-yes] SERVER_BACKUP_FOLDER`)

// runBackup runs the backup commands of §17.8 as root against the agent.
func runBackup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if wantsHelp(args) {
		if err := groupHelp(stdout, errBackupUsage, "Manage the backup location and plans, back up now, or restore this server (§17), as root."); err != nil {
			return err
		}
		return flag.ErrHelp
	}
	if len(args) == 0 {
		return errBackupUsage
	}
	b := backupCLI{ctx: ctx, socket: agent.SocketPath, out: stdout, errOut: stderr}
	switch args[0] {
	case "location":
		return b.location(args[1:])
	case "run":
		return b.run(args[1:])
	case "list", "ls":
		return b.list(args[1:])
	case "restore":
		return b.restore(args[1:])
	// "plans" is how 0.13.0 spelled "plan list".
	case "plans":
		if len(args) != 1 {
			return errBackupUsage
		}
		return b.plans()
	case "plan":
		rest := args[1:]
		if wantsHelp(rest) {
			return runBackup(ctx, []string{"-h"}, stdout, stderr)
		}
		switch {
		case len(rest) == 0:
			return errBackupUsage
		case rest[0] == "list" || rest[0] == "ls":
			if len(rest) != 1 {
				return errBackupUsage
			}
			return b.plans()
		case len(rest) < 2:
			return errBackupUsage
		}
		return b.plan(rest[0], rest[1], rest[2:])
	case "restore-server":
		return b.restoreServer(args[1:])
	}
	return errBackupUsage
}

// restoreServer puts a server backup back (§17.6). It stops Paddock, so it asks for -yes.
func (b backupCLI) restoreServer(args []string) error {
	fs := b.flags("restore-server", "paddock backup restore-server [-yes] SERVER_BACKUP_FOLDER",
		"Repair this server from a server backup (§17.6). Without -yes it only says what it would do.")
	yes := fs.Bool("yes", false, "stop Paddock and replace its data with the backup's")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errBackupUsage
	}
	dir := fs.Arg(0)
	if !*yes {
		_, err := fmt.Fprintf(b.out, `restore-server stops paddock-web and paddock-agent, replaces state.db, web.db, web.env,
certificates, mod_md's store and the phpMyAdmin secret with those in
  %s
keeping each replaced path beside itself, then puts back SFTP and DB password hashes,
reconciles, reloads the front Apache and starts Paddock again. Vhost files and databases
are not touched. Run it again with -yes to go ahead.
`, dir)
		if err != nil {
			return err
		}
		return errors.New("not restored: -yes not given")
	}
	if os.Geteuid() != 0 {
		return errors.New("restore-server must run as root")
	}
	res, err := ops.RestoreServer(b.ctx, ops.RestoreServerOptions{
		Dir: dir, FS: &ops.HostFS{}, Run: system.Exec{}, Now: time.Now, Out: b.out,
		LookupUser: func(name string) (int, error) {
			u, err := user.Lookup(name)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(u.Uid)
		},
		LookupGroup: func(name string) (int, error) {
			g, err := user.LookupGroup(name)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(g.Gid)
		},
		Call: b.callWhenUp,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(b.out, "Restored %d paths; the replaced ones are kept with the suffix %s.\n"+
		"Put back %d SFTP and %d DB password hashes; skipped %d.\n",
		len(res.Replaced), res.Kept, res.Accounts.SFTP, res.Accounts.MariaDB, len(res.Accounts.Skipped))
	return err
}

// agentStartWait is how long restore-server waits for the restarted agent's socket.
const agentStartWait = 2 * time.Minute

// callWhenUp calls the agent, retrying the connection while it starts.
func (b backupCLI) callWhenUp(ctx context.Context, op string, in, out any) error {
	deadline := time.Now().Add(agentStartWait)
	for {
		client, err := agent.Dial(ctx, b.socket)
		if err == nil {
			defer client.Close()
			ctx, cancel := context.WithTimeout(ctx, backupTimeout)
			defer cancel()
			return client.Call(ctx, op, nil, "", in, out)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the agent did not start: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

type backupCLI struct {
	ctx         context.Context
	socket      string
	out, errOut io.Writer
}

func (b backupCLI) call(op string, in, out any) error {
	ctx, cancel := context.WithTimeout(b.ctx, backupTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, b.socket)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(ctx, op, nil, "", in, out)
}

// await runs a long operation as a job and waits for it; interrupting the CLI leaves the job
// running in the agent.
func (b backupCLI) await(op string, in, out any) error {
	ctx, cancel := context.WithTimeout(b.ctx, backupTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, b.socket)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Await(ctx, op, nil, "", in, out)
}

func (b *backupCLI) flags(name, synopsis, about string) *flag.FlagSet {
	fs := newFlags("backup "+name, synopsis, about, b.errOut)
	fs.StringVar(&b.socket, "socket", agent.SocketPath, "agent socket path")
	return fs
}

func (b backupCLI) location(args []string) error {
	fs := b.flags("location", "paddock backup location [-floor PERCENT] [PATH]",
		"Show or set where backups go and the share of that filesystem they leave free.")
	floor := fs.Int("floor", 0, "the share of the location's filesystem, 0 to 90 percent, backups leave free")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errBackupUsage
	}
	var in ops.BackupLocationArgs
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "floor" {
			in.FloorPct = floor
		}
	})
	if in.FloorPct != nil && (*floor < 0 || *floor > state.MaxBackupFloor) {
		return fmt.Errorf("-floor is 0 to %d percent", state.MaxBackupFloor)
	}
	if fs.NArg() == 1 {
		if err := validate.BackupLocation(fs.Arg(0)); err != nil {
			return err
		}
		in.Path = fs.Arg(0)
	}
	var v ops.BackupLocationView
	if err := b.call("backup.location", in, &v); err != nil {
		return err
	}
	_, err := fmt.Fprintf(b.out, "Backups go to %s and leave %d %% of its filesystem free.\n", v.Location, v.FloorPct)
	return err
}

func (b backupCLI) run(args []string) error {
	fs := b.flags("run", "paddock backup run VHOST | library-OWNER_ACCOUNT | server | -plan NAME",
		"Back up a vhost, an owner's library (such as library-o00003), the server, or every item of a plan now.")
	plan := fs.String("plan", "", "run this plan now instead of backing up one vhost")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if (*plan == "") == (fs.NArg() == 0) || fs.NArg() > 1 {
		return errBackupUsage
	}
	if *plan != "" {
		if err := validate.BackupPlanName(*plan); err != nil {
			return err
		}
		var run ops.BackupPlanRun
		if err := b.await("backup.plan.run", ops.BackupPlanNameArgs{Name: *plan}, &run); err != nil {
			return err
		}
		for _, v := range run.Backups {
			if err := b.printBackup(v); err != nil {
				return err
			}
		}
		for _, f := range run.Failed {
			if _, err := fmt.Fprintf(b.out, "Failed to back up %s: %s\n", f.VhostID, f.Error); err != nil {
				return err
			}
		}
		if len(run.Failed) > 0 {
			return fmt.Errorf("%d of %d backups failed", len(run.Failed), len(run.Failed)+len(run.Backups))
		}
		return nil
	}
	if err := ops.CheckBackupItem(fs.Arg(0)); err != nil {
		return err
	}
	var v ops.BackupView
	if err := b.await("backup.run", ops.BackupRunArgs{VhostID: fs.Arg(0)}, &v); err != nil {
		return err
	}
	return b.printBackup(v)
}

func (b backupCLI) list(args []string) error {
	fs := b.flags("list", "paddock backup list [VHOST | library-OWNER_ACCOUNT | server]",
		"List the newest backup of each vhost, library and the server, or every backup of one.")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errBackupUsage
	}
	if fs.NArg() == 0 {
		return b.status()
	}
	id := fs.Arg(0)
	if err := ops.CheckBackupItem(id); err != nil {
		return err
	}
	var list []ops.BackupRecordView
	if err := b.call("backup.list", ops.BackupListArgs{VhostID: id}, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		_, err := fmt.Fprintf(b.out, "No backups of %s.\n", id)
		return err
	}
	for _, r := range list {
		if _, err := fmt.Fprintln(b.out, describeRecord(r)); err != nil {
			return err
		}
	}
	return nil
}

func (b backupCLI) status() error {
	var st ops.BackupStatusView
	if err := b.call("backup.status", struct{}{}, &st); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(b.out, "Backups go to %s, leaving %d %% free; %s of %s is free there.\n",
		st.Location, st.FloorPct, mebibytes(st.Avail), mebibytes(st.Size)); err != nil {
		return err
	}
	for _, it := range st.Items {
		name := it.VhostID
		if it.Primary != "" {
			name += " " + it.Primary + " (" + it.Owner + ")"
		} else if it.Library {
			name += " (" + it.Owner + ")"
		}
		plans := "no plan"
		if len(it.Plans) > 0 {
			plans = "plans " + strings.Join(it.Plans, ",")
		}
		last := "never backed up"
		if it.Last != nil {
			last = "last " + describeRecord(*it.Last)
		}
		if it.Last != nil && it.Last.Result != state.BackupOK && !it.LastOK.IsZero() {
			last += "; last good " + it.LastOK.Local().Format("2006-01-02 15:04")
		}
		if _, err := fmt.Fprintf(b.out, "%s: %s, %s\n", name, plans, last); err != nil {
			return err
		}
	}
	return nil
}

func describeRecord(r ops.BackupRecordView) string {
	by := "by hand"
	if r.Plan != "" {
		by = "by plan " + r.Plan
	}
	s := fmt.Sprintf("%s %s, %s", path.Join(r.Location, r.Folder), by, r.Result)
	switch r.Result {
	case state.BackupOK:
		s += fmt.Sprintf(": %d files, %d linked, %s written", r.Files, r.Linked, mebibytes(r.Bytes))
	case state.BackupFailed:
		s += ": " + r.Error
	}
	return s
}

// restore puts a vhost's folders or one database back from a backup (§17.6), replacing what
// is there now.
func (b backupCLI) restore(args []string) error {
	fs := b.flags("restore", "paddock backup restore VHOST BACKUP -files public|private|all | -db DATABASE | library-OWNER_ACCOUNT BACKUP",
		"Replace a vhost's public or private folder, or both, or one database, or an owner's library, with a backup's copy. BACKUP is a folder name paddock backup list shows, such as 20261204-030000.")
	files := fs.String("files", "", "the folders to restore: public, private or all")
	db := fs.String("db", "", "the database to restore, such as v00012_app")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errBackupUsage
	}
	if owner, ok := ops.LibraryItemOwner(fs.Arg(0)); ok {
		if *files != "" || *db != "" {
			return errBackupUsage
		}
		var res ops.BackupRestoreResult
		if err := b.await("owner.library.restore", ops.LibraryBackupArgs{OwnerID: owner, Backup: path.Base(fs.Arg(1))}, &res); err != nil {
			return err
		}
		_, err := fmt.Fprintf(b.out, "Restored %s from backup %s.\n", fs.Arg(0), res.Backup)
		return err
	}
	if (*files == "") == (*db == "") {
		return errBackupUsage
	}
	vhost, name := fs.Arg(0), path.Base(fs.Arg(1))
	if _, err := validate.VhostID(vhost); err != nil {
		return err
	}
	var res ops.BackupRestoreResult
	if err := b.await("backup.restore", ops.BackupRestoreArgs{VhostID: vhost, Backup: name, Files: *files, Database: *db}, &res); err != nil {
		return err
	}
	what := strings.Join(res.Folders, " and ")
	if res.Database != "" {
		what = "database " + res.Database
	}
	_, err := fmt.Fprintf(b.out, "Restored %s of %s from backup %s.\n", what, vhost, res.Backup)
	return err
}

func (b backupCLI) printBackup(v ops.BackupView) error {
	_, err := fmt.Fprintf(b.out, "Backed up %s to %s: %d files, %d unchanged and linked, %s written.\n",
		v.VhostID, path.Join(v.Location, v.Folder), v.Files, v.Linked, mebibytes(v.Bytes))
	return err
}

func mebibytes[T int64 | uint64](n T) string {
	if n >= 1<<30 {
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

func (b backupCLI) listPlans() ([]ops.BackupPlanView, error) {
	var plans []ops.BackupPlanView
	return plans, b.call("backup.plans", struct{}{}, &plans)
}

func (b backupCLI) plans() error {
	plans, err := b.listPlans()
	if err != nil {
		return err
	}
	if len(plans) == 0 {
		_, err := fmt.Fprintln(b.out, "No backup plans; add one with paddock backup plan add.")
		return err
	}
	for _, p := range plans {
		if _, err := fmt.Fprintln(b.out, describePlan(p)); err != nil {
			return err
		}
	}
	return nil
}

func describePlan(p ops.BackupPlanView) string {
	covers := "all vhosts"
	switch {
	case len(p.Owners) > 0:
		covers = "owners " + strings.Join(p.Owners, ",")
	case len(p.Vhosts) > 0:
		covers = "vhosts " + strings.Join(p.Vhosts, ",")
	}
	var what []string
	if p.Files {
		what = append(what, "files")
	}
	if p.Databases {
		what = append(what, "databases")
	}
	if !p.Files && !p.Databases {
		covers = "no vhosts"
	}
	if p.Server {
		what = append(what, "the server")
	}
	state := "enabled"
	if !p.Enabled {
		state = "disabled"
	}
	s := fmt.Sprintf("%s: %s, %s, %s, keeps %d, %s, last due %s", p.Name, p.Schedule, covers,
		strings.Join(what, " and "), p.Keep, state, p.LastDue.Local().Format("2006-01-02 15:04"))
	if !p.Next.IsZero() {
		s += ", next " + p.Next.Local().Format("2006-01-02 15:04")
	}
	return s
}

func (b backupCLI) plan(verb, name string, args []string) error {
	isHelp := func(arg string) bool { return slices.Contains(helpArgs[1:], arg) }
	if isHelp(name) || slices.ContainsFunc(args, isHelp) {
		if verb != "add" && verb != "edit" {
			if err := groupHelp(b.out, errBackupUsage, "Manage backup plans (§17.3)."); err != nil {
				return err
			}
			return flag.ErrHelp
		}
		fs, _ := b.planFlags(verb, ops.BackupPlanArgs{Keep: 7, Files: true, Databases: true, Enabled: true})
		fs.Usage()
		return flag.ErrHelp
	}
	if err := validate.BackupPlanName(name); err != nil {
		return err
	}
	switch verb {
	case "remove":
		if len(args) > 0 {
			return errBackupUsage
		}
		if err := b.call("backup.plan.remove", ops.BackupPlanNameArgs{Name: name}, nil); err != nil {
			return err
		}
		_, err := fmt.Fprintf(b.out, "Removed backup plan %s; its backups stay.\n", name)
		return err
	case "add", "edit":
	default:
		return errBackupUsage
	}

	a := ops.BackupPlanArgs{Name: name, Keep: 7, Files: true, Databases: true, Enabled: true}
	if verb == "edit" {
		plans, err := b.listPlans()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(plans, func(p ops.BackupPlanView) bool { return p.Name == name })
		if i < 0 {
			return fmt.Errorf("backup plan %s not found", name)
		}
		a = plans[i].BackupPlanArgs
	}
	fs, apply := b.planFlags(verb, a)
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errBackupUsage
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if verb == "add" && !set["schedule"] {
		return errors.New("a new plan needs -schedule")
	}
	a = apply(a)
	// Naming one kind of target replaces the other.
	if set["owners"] && !set["vhosts"] {
		a.Vhosts = nil
	}
	if set["vhosts"] && !set["owners"] {
		a.Owners = nil
	}
	if err := b.call("backup.plan."+verb, a, nil); err != nil {
		return err
	}
	plans, err := b.listPlans()
	if err != nil {
		return err
	}
	for _, p := range plans {
		if p.Name == name {
			_, err = fmt.Fprintln(b.out, describePlan(p))
		}
	}
	return err
}

// planFlags defines plan add's and edit's flags with a's values as defaults, and returns a
// function that copies the parsed values into a plan.
func (b *backupCLI) planFlags(verb string, a ops.BackupPlanArgs) (*flag.FlagSet, func(ops.BackupPlanArgs) ops.BackupPlanArgs) {
	fs := b.flags("plan "+verb, "paddock backup plan "+verb+" NAME [flags]",
		"Add a backup plan, or change the flags given of one (§17.3). Naming owners replaces vhosts, and the other way round.")
	schedule := fs.String("schedule", a.Schedule, "every Nm, hourly at :MM, daily at HH:MM or weekly on Day at HH:MM")
	keep := fs.Int("keep", a.Keep, "how many backups of each vhost to keep")
	owners := fs.String("owners", strings.Join(a.Owners, ","), "comma-separated owners whose vhosts to back up")
	vhosts := fs.String("vhosts", strings.Join(a.Vhosts, ","), "comma-separated vhosts to back up")
	files := fs.Bool("files", a.Files, "back up files")
	databases := fs.Bool("databases", a.Databases, "back up databases")
	server := fs.Bool("server", a.Server, "also back up the server's own data (§17.4)")
	disabled := fs.Bool("disabled", !a.Enabled, "keep the plan but do not run it")
	return fs, func(a ops.BackupPlanArgs) ops.BackupPlanArgs {
		a.Schedule, a.Keep, a.Files, a.Databases, a.Server, a.Enabled = *schedule, *keep, *files, *databases, *server, !*disabled
		a.Owners, a.Vhosts = list(*owners), list(*vhosts)
		return a
	}
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
