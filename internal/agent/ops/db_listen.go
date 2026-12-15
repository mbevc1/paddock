package ops

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

const (
	firewallCmd = "/usr/bin/firewall-cmd"
	// firewallNoMatch is firewall-cmd's exit code when a queried rule is absent.
	firewallNoMatch = 1
	// maxListenAddresses and maxListenNetworks bound db.listen.set's input.
	maxListenAddresses = 8
	maxListenNetworks  = 16
)

// DBListenArgs replaces the extra addresses MariaDB listens on; an empty list leaves only
// 127.0.0.1.
type DBListenArgs struct {
	Addresses []state.DBListenAddress `json:"addresses"`
}

// DBListenView lists the extra listen addresses.
type DBListenView struct {
	Addresses []state.DBListenAddress `json:"addresses"`
}

// DBListenResult tells whether MariaDB restarted to apply the change.
type DBListenResult struct {
	Restarted bool `json:"restarted"`
}

func registerDBListen(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "db.listen.get", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		addrs, err := store.DBListen(ctx)
		if err != nil {
			return nil, err
		}
		return DBListenView{Addresses: addrs}, nil
	}})
	r.Register(agent.Op{Name: "db.listen.set", Class: agent.ClassAdmin, Root: true, Long: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBListenArgs](c)
		if err != nil {
			return nil, err
		}
		return setDBListen(ctx, store, h, args)
	}})
}

// canonicalListen validates the addresses and their networks and sorts both.
func canonicalListen(in []state.DBListenAddress) ([]state.DBListenAddress, error) {
	if len(in) > maxListenAddresses {
		return nil, api.Errorf(api.CodeInvalidArgument, "at most %d listen addresses", maxListenAddresses)
	}
	out := make([]state.DBListenAddress, 0, len(in))
	for _, a := range in {
		addr, err := validate.DBListenAddress(a.Address)
		if err != nil {
			return nil, invalidArg(err)
		}
		if slices.ContainsFunc(out, func(o state.DBListenAddress) bool { return o.Address == addr }) {
			return nil, api.Errorf(api.CodeInvalidArgument, "listen address %s is given twice", addr)
		}
		if len(a.Networks) == 0 || len(a.Networks) > maxListenNetworks {
			return nil, api.Errorf(api.CodeInvalidArgument, "listen address %s needs 1 to %d source networks", addr, maxListenNetworks)
		}
		nets := make([]string, 0, len(a.Networks))
		for _, n := range a.Networks {
			canon, err := validate.DBSourceNetwork(n)
			if err != nil {
				return nil, invalidArg(err)
			}
			if !slices.Contains(nets, canon) {
				nets = append(nets, canon)
			}
		}
		slices.Sort(nets)
		out = append(out, state.DBListenAddress{Address: addr, Networks: nets, Disabled: a.Disabled})
	}
	slices.SortFunc(out, func(a, b state.DBListenAddress) int { return strings.Compare(a.Address, b.Address) })
	return out, nil
}

// listenRules returns the firewalld rich rules that open port 3306 on each enabled address to
// its networks. Inputs are canonical, so the rule text holds only digits, dots and slashes.
func listenRules(addrs []state.DBListenAddress) []string {
	var rules []string
	for _, a := range addrs {
		if a.Disabled {
			continue
		}
		for _, n := range a.Networks {
			rules = append(rules, fmt.Sprintf(`rule family="ipv4" source address="%s" destination address="%s" port port="3306" protocol="tcp" accept`, n, a.Address))
		}
	}
	return rules
}

// listenAddrs returns the enabled addresses.
func listenAddrs(addrs []state.DBListenAddress) []string {
	out := []string{}
	for _, a := range addrs {
		if !a.Disabled {
			out = append(out, a.Address)
		}
	}
	return out
}

// setDBListen applies the listen addresses in an order that never opens more than the old or
// the new setting does: obsolete firewall rules go first, then MariaDB restarts with the new
// bind-address, then the new rules open. A failed step undoes the ones before it.
func setDBListen(ctx context.Context, store *state.Store, h *Host, args DBListenArgs) (DBListenResult, error) {
	want, err := canonicalListen(args.Addresses)
	if err != nil {
		return DBListenResult{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, err := store.DBListen(ctx)
	if err != nil {
		return DBListenResult{}, err
	}
	if len(listenAddrs(want)) > 0 {
		if err := checkLocalAccounts(ctx, h); err != nil {
			return DBListenResult{}, err
		}
	}
	oldRules, newRules := listenRules(old), listenRules(want)
	undo := rollback{h: h}
	fail := func(err error) (DBListenResult, error) {
		undo.run(context.WithoutCancel(ctx))
		return DBListenResult{}, err
	}

	for _, rule := range oldRules {
		if slices.Contains(newRules, rule) {
			continue
		}
		if err := h.firewallRule(ctx, "remove", rule); err != nil {
			return fail(err)
		}
		undo.add(func(ctx context.Context) error { return h.firewallRule(ctx, "add", rule) })
	}

	restarted := false
	if !slices.Equal(listenAddrs(old), listenAddrs(want)) {
		change, err := writeDBListen(h, listenAddrs(want))
		if err != nil {
			return fail(h.applyFailed("writing "+render.DBListenPath, err))
		}
		undo.add(func(ctx context.Context) error {
			if err := change.Restore(); err != nil {
				return err
			}
			return h.restartDB(ctx)
		})
		if err := h.restartDB(ctx); err != nil {
			return fail(err)
		}
		restarted = true
	}

	for _, rule := range newRules {
		if slices.Contains(oldRules, rule) {
			continue
		}
		if err := h.firewallRule(ctx, "add", rule); err != nil {
			return fail(err)
		}
		undo.add(func(ctx context.Context) error { return h.firewallRule(ctx, "remove", rule) })
	}

	if err := store.SetDBListen(ctx, want); err != nil {
		return fail(err)
	}
	undo.add(func(ctx context.Context) error {
		if err := store.SetDBListen(ctx, old); err != nil {
			return err
		}
		return syncRemoteAccounts(ctx, store, h)
	})
	if err := syncRemoteAccounts(ctx, store, h); err != nil {
		return fail(err)
	}
	return DBListenResult{Restarted: restarted}, nil
}

// checkLocalAccounts refuses to open MariaDB to the network while an account could log in from
// it: any account for a host other than this machine, or one with an empty user name, except
// remote access accounts, which syncRemoteAccounts keeps to state.
func checkLocalAccounts(ctx context.Context, h *Host) error {
	rows, err := h.db().Query(ctx, "SELECT User, Host FROM mysql.global_priv WHERE Host NOT IN ('localhost', '127.0.0.1', '::1') OR User = '';\n")
	if err != nil {
		return h.applyFailed("reading MariaDB's accounts", err)
	}
	var found []string
	for _, r := range rows {
		if len(r) == 2 && !mariadb.IsRemoteAccount(r[0], r[1]) {
			found = append(found, fmt.Sprintf("'%s'@'%s'", r[0], r[1]))
		}
	}
	if len(found) > 0 {
		return api.Errorf(api.CodeConflict, "MariaDB has accounts that could log in over the network: %s; drop them first", strings.Join(found, ", "))
	}
	return nil
}

// writeDBListen writes the listen option file, or removes it when only 127.0.0.1 is wanted.
func writeDBListen(h *Host, addrs []string) (*render.Change, error) {
	if len(addrs) == 0 {
		return h.Files.Remove(render.DBListenPath)
	}
	f, err := render.DBListen(addrs)
	if err != nil {
		return nil, err
	}
	return h.Files.Write(f)
}

// restartDB restarts MariaDB and waits until it answers.
func (h *Host) restartDB(ctx context.Context) error {
	if err := h.run(ctx, systemctl, "restart", mariadbUnit); err != nil {
		return h.applyFailed("restarting MariaDB", err)
	}
	if _, err := h.waitForDB(ctx); err != nil {
		return h.applyFailed("waiting for MariaDB to answer after its restart", err)
	}
	return nil
}

// firewallRule adds or removes a rich rule in firewalld's default zone, in both the running and
// the permanent configuration, skipping a configuration that already matches. Changing each one
// directly, rather than reloading, keeps runtime changes an admin made by hand.
func (h *Host) firewallRule(ctx context.Context, verb, rule string) error {
	for _, permanent := range []bool{false, true} {
		var scope []string
		if permanent {
			scope = []string{"--permanent"}
		}
		err := h.run(ctx, append(append([]string{firewallCmd}, scope...), "--query-rich-rule="+rule)...)
		present := err == nil
		if err != nil && exitCode(err) != firewallNoMatch {
			return h.applyFailed("querying the firewall", err)
		}
		if present == (verb == "add") {
			continue
		}
		if err := h.run(ctx, append(append([]string{firewallCmd}, scope...), "--"+verb+"-rich-rule="+rule)...); err != nil {
			return h.applyFailed("changing the firewall", err)
		}
	}
	return nil
}

// reconcileDBListen rewrites the listen option file from state.db and restores missing firewall
// rules. A changed file takes effect when MariaDB next starts; rules nobody recorded are left
// alone, since an admin may have added them.
func reconcileDBListen(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	addrs, err := store.DBListen(ctx)
	if err != nil {
		return err
	}
	change, err := writeDBListen(h, listenAddrs(addrs))
	if err != nil {
		return err
	}
	if change.Changed() {
		res.Changed = append(res.Changed, render.DBListenPath)
	}
	for _, rule := range listenRules(addrs) {
		if err := h.firewallRule(ctx, "add", rule); err != nil {
			return err
		}
	}
	return syncRemoteAccounts(ctx, store, h)
}
