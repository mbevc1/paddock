package web

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
)

func (s *Server) databaseRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: "/admin/database", Perm: PermDatabase, Handler: s.databasePage})
	rt.Handle(Route{Method: "POST", Pattern: "/admin/database", Perm: PermDatabase, Handler: s.changeDatabase})
	rt.Handle(Route{Method: "GET", Pattern: "/admin/database/log/stream", Perm: PermDatabase, Handler: s.databaseLogStream})
}

func (s *Server) changeDatabase(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/database"
	switch r.PostFormValue("action") {
	case "restart":
		s.adminJob(w, r, "db.server.restart", struct{}{}, back)
	case "upgrade":
		s.adminJob(w, r, "db.server.upgrade", struct{}{}, back)
	case "settings":
		s.saveSettings(w, r)
	case "listen_add", "listen_edit", "listen_disable", "listen_enable", "listen_remove":
		s.changeListen(w, r)
	default:
		redirectError(w, r, back, "Unknown action.")
	}
}

// DatabaseData is what the database server page shows. QueriesPerSec is the average since
// MariaDB started; LogOK and SettingsOK are false when the agent could not read them.
type DatabaseData struct {
	Status        ops.DBServerStatus
	QueriesPerSec float64
	Log           ops.DBServerLog
	LogOK         bool
	Settings      []SettingRow
	SettingsOK    bool
	View          ops.DBSettingsView
	// Crowded says one owner's DB users could take every connection MariaDB allows.
	Crowded   bool
	SlowLog   ops.DBSlowLog
	SlowLogOK bool
	// Vhosts is one page of the Status.Vhosts that match Query, the search as the form sends it.
	Vhosts []ops.DBVhostLoad
	Query  string
	// Owner is the owner filter as the form sends it; Owners are its choices.
	Owner  string
	Owners []VhostOwner
	Pager  Pager
	// Listen are the extra addresses MariaDB listens on; ListenOK is false when the agent could
	// not read them.
	Listen   []state.DBListenAddress
	ListenOK bool
}

// ExpectedBind is the bind-address MariaDB runs with once it has the saved, enabled listen
// addresses.
func (d DatabaseData) ExpectedBind() string {
	all := []string{"127.0.0.1"}
	for _, a := range d.Listen {
		if !a.Disabled {
			all = append(all, a.Address)
		}
	}
	return strings.Join(all, ",")
}

// SettingRow is one setting on the page, its values in the units the form takes: MB for
// sizes, seconds for times.
type SettingRow struct {
	ops.DBSettingView
	Label, Help, Unit    string
	Now, Input           string
	MinIn, MaxIn, StepIn string
}

var settingText = map[string][2]string{
	"innodb_buffer_pool_size": {"Buffer pool", "Memory InnoDB caches tables and indexes in; the more of the databases fits, the fewer reads go to disk."},
	"max_connections":         {"Most connections", "Connections MariaDB accepts at once, from every vhost together."},
	"max_allowed_packet":      {"Largest packet", "The largest statement or row a client may send; an import with bigger rows fails."},
	"wait_timeout":            {"Idle timeout", "MariaDB closes a connection that stays idle this long."},
	"slow_query_log":          {"Slow query log", "Logs queries slower than the threshold below; off by default."},
	"long_query_time":         {"Slow query threshold", "How long a query runs before the slow query log records it."},
}

// inUnits writes a setting's value in the form's units.
func inUnits(kind, v string) string {
	if kind != mariadb.KindBytes || v == "" {
		return v
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return v
	}
	return strconv.FormatFloat(n/(1<<20), 'f', -1, 64)
}

func settingRows(v ops.DBSettingsView) []SettingRow {
	var out []SettingRow
	for _, s := range v.Settings {
		text := settingText[s.Name]
		row := SettingRow{DBSettingView: s, Label: text[0], Help: text[1]}
		scale := 1.0
		switch s.Kind {
		case mariadb.KindBytes:
			row.Unit, scale = "MB", 1<<20
		case mariadb.KindSeconds, mariadb.KindDecimal:
			row.Unit = "s"
		}
		row.Now = inUnits(s.Kind, s.Current)
		row.Input = row.Now
		if s.Saved != "" {
			row.Input = inUnits(s.Kind, s.Saved)
		}
		f := func(x float64) string { return strconv.FormatFloat(x/scale, 'f', -1, 64) }
		row.MinIn, row.MaxIn = f(s.Min), f(s.Max)
		switch s.Kind {
		case mariadb.KindDecimal:
			row.StepIn = "0.1"
		case mariadb.KindSwitch:
		default:
			row.StepIn = f(math.Max(s.Step, 1))
		}
		out = append(out, row)
	}
	return out
}

// changedSettings reads the settings form: for each setting, a new value differing from the
// one shown ("was_<name>"), or "default_<name>" ticked to reset it.
func changedSettings(r *http.Request) ([]ops.DBSetArgs, error) {
	var out []ops.DBSetArgs
	for _, st := range mariadb.Settings {
		if r.PostFormValue("default_"+st.Name) != "" {
			out = append(out, ops.DBSetArgs{Name: st.Name})
			continue
		}
		value := strings.TrimSpace(r.PostFormValue("value_" + st.Name))
		if value == "" || value == r.PostFormValue("was_"+st.Name) {
			continue
		}
		v, err := settingValue(st.Name, value)
		if err != nil {
			return nil, err
		}
		out = append(out, ops.DBSetArgs{Name: st.Name, Value: v})
	}
	return out, nil
}

// saveSettings applies the changed settings, then restarts MariaDB when asked.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/database"
	changes, err := changedSettings(r)
	if err != nil {
		redirectError(w, r, back, err.Error())
		return
	}
	for i, c := range changes {
		err := s.adminCall(r, "db.server.set", c, nil)
		if err != nil && i > 0 {
			redirectError(w, r, back, fmt.Sprintf("Saved %d of the changes; %s was not: %s", i, settingText[c.Name][0], agentMessage(err)))
			return
		}
		if err != nil {
			s.agentFailed(w, r, back, err)
			return
		}
	}
	if r.PostFormValue("restart") != "" {
		s.adminJob(w, r, "db.server.restart", struct{}{}, back)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// settingValue turns the form's value into the one the agent takes: MB into bytes.
func settingValue(name, value string) (string, error) {
	s, err := mariadb.LookupSetting(name)
	if err != nil {
		return "", fmt.Errorf("unknown setting")
	}
	value = strings.TrimSpace(value)
	if s.Kind != mariadb.KindBytes {
		return value, nil
	}
	mb, err := strconv.ParseInt(value, 10, 64)
	if err != nil || mb < 0 || mb > math.MaxInt64>>20 {
		return "", fmt.Errorf("%s is a whole number of MB", settingText[name][0])
	}
	return strconv.FormatInt(mb<<20, 10), nil
}

func (s *Server) databasePage(w http.ResponseWriter, r *http.Request) {
	var d DatabaseData
	if !s.adminRead(w, r, "db.server.status", struct{}{}, &d.Status) {
		return
	}
	if d.Status.UptimeSeconds > 0 {
		d.QueriesPerSec = float64(d.Status.Queries) / float64(d.Status.UptimeSeconds)
	}
	var log ops.DBServerLog
	if err := s.adminCall(r, "db.server.log", struct{}{}, &log); err == nil {
		d.Log, d.LogOK = log, true
	}
	if d.Status.Reachable {
		d.SlowLogOK = s.adminCall(r, "db.server.slowlog", struct{}{}, &d.SlowLog) == nil
	}
	var listen ops.DBListenView
	if err := s.adminCall(r, "db.listen.get", struct{}{}, &listen); err == nil {
		d.Listen, d.ListenOK = listen.Addresses, true
	}
	if err := s.adminCall(r, "db.server.settings", struct{}{}, &d.View); err == nil {
		d.Settings, d.SettingsOK = settingRows(d.View), true
		d.Crowded = d.Status.MaxConnections > 0 && d.View.OwnerConnections >= d.Status.MaxConnections
	}
	d.Query = strings.TrimSpace(r.URL.Query().Get("q"))
	query := newTextQuery(d.Query)
	seen, names := map[int64]bool{}, map[int64]string{}
	for _, v := range d.Status.Vhosts {
		seen[v.OwnerID], names[v.OwnerID] = true, v.Owner
	}
	d.Owners, d.Owner = ownerChoices(seen, names, r.URL.Query().Get("owner"))
	var matched []ops.DBVhostLoad
	for _, v := range d.Status.Vhosts {
		if (d.Owner == "" || strconv.FormatInt(v.OwnerID, 10) == d.Owner) && query.matches(v.Primary, v.VhostID, v.Owner) {
			matched = append(matched, v)
		}
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	d.Pager = newPager("/admin/database", filterValues("q", d.Query, "owner", d.Owner), page, len(matched), vhostPageSize)
	d.Pager.Label, d.Pager.Noun, d.Pager.One, d.Pager.Fragment = "Vhost pages", "vhosts", "vhost", "vhosts"
	start := d.Pager.Offset(vhostPageSize)
	d.Vhosts = matched[start:min(start+vhostPageSize, len(matched))]
	s.render(w, r, http.StatusOK, "database.html", Page{Title: "Database server", Data: d, Error: queryMessage(r, "error")})
}

// duration formats seconds as the two largest of days, hours and minutes, such as "3 d 4 h".
func duration(secs int64) string {
	d, h, m := secs/86400, secs%86400/3600, secs%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%d d %d h", d, h)
	case h > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case m > 0:
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d s", secs)
}

// changeListen adds a listen address, changes the networks of one, disables, enables or
// removes it; the agent validates the result and applies it as a job.
func (s *Server) changeListen(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/database"
	var cur ops.DBListenView
	if err := s.adminCall(r, "db.listen.get", struct{}{}, &cur); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	action, addr := r.PostFormValue("action"), strings.TrimSpace(r.PostFormValue("address"))
	next := append([]state.DBListenAddress{}, cur.Addresses...)
	i := slices.IndexFunc(next, func(a state.DBListenAddress) bool { return a.Address == addr })
	networks := strings.FieldsFunc(r.PostFormValue("networks"), func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
	switch {
	case action == "listen_add" && i >= 0:
		redirectError(w, r, back, addr+" is already listed; use its Edit to change the networks.")
		return
	case action != "listen_add" && i < 0:
		redirectError(w, r, back, "That listen address is not listed.")
		return
	case (action == "listen_add" || action == "listen_edit") && (addr == "" || len(networks) == 0):
		redirectError(w, r, back, "Give the address and at least one source network, such as 10.8.0.0/24.")
		return
	}
	switch action {
	case "listen_add":
		next = append(next, state.DBListenAddress{Address: addr, Networks: networks})
		slices.SortFunc(next, func(a, b state.DBListenAddress) int { return strings.Compare(a.Address, b.Address) })
	case "listen_edit":
		next[i].Networks = networks
	case "listen_disable", "listen_enable":
		next[i].Disabled = action == "listen_disable"
	case "listen_remove":
		next = slices.Delete(next, i, i+1)
	}
	s.adminJob(w, r, "db.listen.set", ops.DBListenArgs{Addresses: next}, back)
}
