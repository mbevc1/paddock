package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
)

// DBSettingView is one setting of §18.3: MariaDB's current value (empty when it does not
// answer), the value an admin chose (empty for none), its default and its range.
type DBSettingView struct {
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`
	Current string  `json:"current"`
	Saved   string  `json:"saved,omitempty"`
	Default string  `json:"default"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Step    float64 `json:"step"`
}

// DBSettingsView is what db.server.settings returns. SuggestedBufferPool is a quarter of the
// server's memory, since PHP and Apache share it. OwnerConnections is the most connections
// one owner's DB users could hold together, Owner's, each at the owner's
// max_user_connections.
type DBSettingsView struct {
	Settings            []DBSettingView `json:"settings"`
	RAMBytes            uint64          `json:"ram_bytes"`
	SuggestedBufferPool int64           `json:"suggested_buffer_pool"`
	OwnerConnections    int64           `json:"owner_connections"`
	Owner               string          `json:"owner,omitempty"`
}

// DBSetArgs set one setting; an empty Value returns it to MariaDB's default.
type DBSetArgs struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func registerDBSettings(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "db.server.settings", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return dbSettings(ctx, store, h)
	}})
	r.Register(agent.Op{Name: "db.server.set", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[DBSetArgs](c)
		if err != nil {
			return nil, err
		}
		return nil, setDBSetting(ctx, store, h, args)
	}})
}

func (h *Host) memTotal() (uint64, error) {
	if h.MemTotal != nil {
		return h.MemTotal()
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "MemTotal:" && f[2] == "kB" {
			kb, err := strconv.ParseUint(f[1], 10, 64)
			return kb * 1024, err
		}
	}
	return 0, errors.New("/proc/meminfo has no MemTotal")
}

func dbSettings(ctx context.Context, store *state.Store, h *Host) (DBSettingsView, error) {
	ram, err := h.memTotal()
	if err != nil {
		return DBSettingsView{}, h.applyFailed("reading the server's memory", err)
	}
	saved, err := store.DBSettings(ctx)
	if err != nil {
		return DBSettingsView{}, err
	}
	current := map[string]string{}
	if rows, err := h.db().Query(ctx, mariadb.SettingValues()); err != nil {
		h.logger().Warn("reading MariaDB's settings failed", "err", err)
	} else {
		for _, r := range rows {
			if len(r) == 2 {
				current[r[0]] = r[1]
			}
		}
	}
	step := float64(128 << 20)
	v := DBSettingsView{RAMBytes: ram, SuggestedBufferPool: int64(math.Max(step, math.Floor(float64(ram)/4/step)*step))}
	for _, s := range mariadb.Settings {
		cur := current[s.Name]
		if s.Kind == mariadb.KindDecimal {
			if f, err := strconv.ParseFloat(cur, 64); err == nil {
				cur = strconv.FormatFloat(f, 'f', -1, 64)
			}
		}
		v.Settings = append(v.Settings, DBSettingView{Name: s.Name, Kind: s.Kind, Current: cur, Saved: saved[s.Name],
			Default: s.Default, Min: s.Min, Max: s.Limit(ram), Step: s.Step})
	}
	v.OwnerConnections, v.Owner, err = ownerConnections(ctx, store)
	return v, err
}

// ownerConnections returns the most connections one owner's DB users could open together, and
// that owner. Each vhost has its primary DB user, and each user may hold the owner's
// max_user_connections; phpMyAdmin's temporary users are left out.
func ownerConnections(ctx context.Context, store *state.Store) (int64, string, error) {
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return 0, "", err
	}
	var most int64
	var who string
	for _, o := range owners {
		limits, err := store.GetLimits(ctx, o.ID)
		if err != nil {
			return 0, "", err
		}
		vhosts, err := store.ListVhosts(ctx, o.ID)
		if err != nil {
			return 0, "", err
		}
		var users int64
		for _, sv := range vhosts {
			if sv.IsRedirect() {
				continue
			}
			extra, err := store.ListDBUsers(ctx, sv.N)
			if err != nil {
				return 0, "", err
			}
			users += 1 + int64(len(extra))
		}
		if n := users * int64(limits.MaxUserConnections); n > most {
			most, who = n, o.Name
		}
	}
	return most, who, nil
}

// setDBSetting writes the option file with the new value first, so the value survives a
// restart, then applies it with SET GLOBAL; if MariaDB refuses it, the previous file returns.
func setDBSetting(ctx context.Context, store *state.Store, h *Host, args DBSetArgs) error {
	s, err := mariadb.LookupSetting(args.Name)
	if err != nil {
		return invalidArg(err)
	}
	canonical := ""
	if args.Value != "" {
		ram, err := h.memTotal()
		if err != nil {
			return h.applyFailed("reading the server's memory", err)
		}
		if canonical, err = s.Canonical(args.Value, ram); err != nil {
			return invalidArg(err)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	saved, err := store.DBSettings(ctx)
	if err != nil {
		return err
	}
	if canonical == "" {
		delete(saved, s.Name)
	} else {
		saved[s.Name] = canonical
	}
	change, err := writeDBTuning(h, saved)
	if err != nil {
		return h.applyFailed("writing "+render.DBTuningPath, err)
	}
	sql, err := mariadb.SetGlobal(s.Name, canonical)
	if err != nil {
		return invalidArg(err)
	}
	if _, err := h.db().Exec(ctx, sql); err != nil {
		if rerr := change.Restore(); rerr != nil {
			h.logger().Error("restoring "+render.DBTuningPath+" failed", "err", rerr)
		}
		return h.applyFailed(fmt.Sprintf("setting %s", s.Name), err)
	}
	return store.SetDBSetting(ctx, s.Name, canonical)
}

// writeDBTuning writes the option file for saved, or removes it when nothing is saved.
func writeDBTuning(h *Host, saved map[string]string) (*render.Change, error) {
	if len(saved) == 0 {
		return h.Files.Remove(render.DBTuningPath)
	}
	f, err := render.DBTuning(saved)
	if err != nil {
		return nil, err
	}
	return h.Files.Write(f)
}

// reconcileDBTuning rewrites the option file from state.db. A changed file takes effect when
// MariaDB next starts; the running server keeps the values db.server.set gave it.
func reconcileDBTuning(ctx context.Context, store *state.Store, h *Host, res *ReconcileResult) error {
	saved, err := store.DBSettings(ctx)
	if err != nil {
		return err
	}
	change, err := writeDBTuning(h, saved)
	if err != nil {
		return err
	}
	if change.Changed() {
		res.Changed = append(res.Changed, render.DBTuningPath)
	}
	return nil
}
