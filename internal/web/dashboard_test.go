package web

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/web/store"
)

func TestAdminDashboardCountsWhatNeedsAttention(t *testing.T) {
	h, b := adminOverviewHarness(t)
	soon, later := h.now.Add(3*24*time.Hour), h.now.Add(60*24*time.Hour)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &soon},
				Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later},
				Backend: ops.UnitActive, FPM: ops.UnitInactive},
			{ID: "v00003", OwnerID: 4, Primary: "old.example.net", Status: "active", Cert: ops.CertStatus{Error: "rate limited"}, Redirect: true},
			{ID: "v00004", OwnerID: 3, Primary: "ok.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &later},
				Backend: ops.UnitActive, FPM: ops.UnitActive},
		}, nil
	})
	h.agent.on("db.server.check", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerCheck{UpgradeNeeded: true}, nil
	})
	h.agent.on("db.server.version", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.DBServerView{Product: "MariaDB", Version: "10.11.10"}, nil
	})
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.BackupItemView{
			{VhostID: "v00001", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: state.BackupFailed}},
			{VhostID: "v00002", Plans: []string{}},
			{VhostID: "library-o00003", Library: true, Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: state.BackupFailed}},
			{VhostID: "v00004", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: "ok"}},
		}, nil
	})
	body := b.do("GET", "/dashboard", nil).Body.String()
	// Expiring, stopped FPM and certificate error make three vhosts, and the outdated MariaDB a fourth.
	wantBody(t, body,
		`<a class="tile alert" href="/admin/status?problems=1"><span class="tile-label">Health problems</span><span class="tile-value">4</span></a>`,
		`<a class="tile alert" href="/admin/status?problems=certs"><span class="tile-label">Certificates</span><span class="tile-value">2</span></a>`,
		`<a class="tile alert" href="/admin/backups"><span class="tile-label">Backups failed</span><span class="tile-value">2</span></a>`,
		`<a class="tile warn" href="/admin/backups"><span class="tile-label">Not in a backup plan</span><span class="tile-value">1</span></a>`,
		`<a class="tile alert" href="/admin/database"><span class="tile-label">MariaDB</span><span class="tile-text">10.11.10 <span class="badge suspended">upgrade needed</span></span></a>`)

	status := b.do("GET", "/admin/status", nil).Body.String()
	if !strings.Contains(status, `<span class="tile-label">Problems</span><span class="tile-value">4</span>`) {
		t.Error("the status page counts problems differently from the dashboard")
	}
}

func TestAdminDashboardWithNothingWrong(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostHealth{}, nil })
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.BackupItemView{}, nil })
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile" href="/admin/status?problems=1"><span class="tile-label">Health problems</span><span class="tile-value">0</span></a>`,
		`<a class="tile" href="/admin/backups"><span class="tile-label">Backups failed</span><span class="tile-value">0</span></a>`)
	if strings.Contains(body, "tile alert") || strings.Contains(body, "tile warn") {
		t.Error("a dashboard with nothing wrong marks a tile")
	}
}

func TestOwnerDashboardShowsCounts(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{
			{ID: "v00001", OwnerID: 3, Status: "active", Primary: "shop.example.com"},
			{ID: "v00002", OwnerID: 3, Status: "suspended", SuspendedBy: "owner", Primary: "blog.example.com"},
			{ID: "v00003", OwnerID: 3, Status: "active", Primary: "api.example.com"},
		}, nil
	})
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd", Limits: ops.LimitsView{MaxVhosts: 5, MaxDatabases: 10}}, nil
	})
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.BackupItemView{{VhostID: "v00001", Last: &ops.BackupRecordView{Result: state.BackupFailed}}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile" href="/vhosts"><span class="tile-label">Vhosts</span><span class="tile-value">3<small> / 5</small></span></a>`,
		`<a class="tile" href="/vhosts?status=active"><span class="tile-label">Active</span><span class="tile-value">2</span></a>`,
		`<a class="tile" href="/vhosts?status=suspended"><span class="tile-label">Suspended or disabled</span><span class="tile-value">1</span></a>`,
		`<a class="tile alert" href="/vhosts"><span class="tile-label">Backups failed</span><span class="tile-value">1</span></a>`,
		`<span class="tile-label">Databases</span>`)
	for _, unwanted := range []string{"<table", "shop.example.com", "/disable"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the owner dashboard repeats the vhosts list: %q", unwanted)
		}
	}
}

func TestOwnerDashboardWithNoFailedBackups(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00001", OwnerID: 3, Status: "active", Primary: "shop.example.com"}}, nil
	})
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.BackupItemView{{VhostID: "v00001", Plans: []string{"nightly"}, Last: &ops.BackupRecordView{Result: "ok"}}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<a class="tile" href="/vhosts"><span class="tile-label">Backups failed</span><span class="tile-value">0</span></a>`)
	if strings.Contains(body, "tile alert") {
		t.Error("no failed backups marks a tile")
	}

	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, "Backups failed") {
		t.Error("an unreadable backup status shows a count")
	}
}

func TestStatusPageShowsOnlyProblems(t *testing.T) {
	h, b := adminOverviewHarness(t)
	soon, later := h.now.Add(3*24*time.Hour), h.now.Add(60*24*time.Hour)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &soon}, Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitInactive},
			{ID: "v00003", OwnerID: 3, Primary: "ok.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive,
				TempName: "k3x9q2m7ab.staging.example.net"},
		}, nil
	})
	wantBody(t, b.do("GET", "/admin/status", nil).Body.String(),
		`<code class="muted id">v00003</code> <span class="badge suspended" title="Served only at k3x9q2m7ab.staging.example.net">temporary name</span></td>`)
	rows := func(query string) []string {
		t.Helper()
		body := b.do("GET", "/admin/status"+query, nil).Body.String()
		var got []string
		for _, id := range []string{"v00001", "v00002", "v00003"} {
			if strings.Contains(body, `<a href="/vhosts/`+id+`">`) {
				got = append(got, id)
			}
		}
		return got
	}
	for query, want := range map[string][]string{
		"":                {"v00001", "v00002", "v00003"},
		"?problems=1":     {"v00001", "v00002"},
		"?problems=certs": {"v00001"},
		"?problems=other": {"v00001", "v00002", "v00003"},
	} {
		if got := rows(query); !slices.Equal(got, want) {
			t.Errorf("%q shows %q, want %q", query, got, want)
		}
	}
	body := b.do("GET", "/admin/status?problems=certs", nil).Body.String()
	wantBody(t, body, `<a class="tile alert" href="/admin/status?problems=1"><span class="tile-label">Problems</span><span class="tile-value">2</span></a>`,
		`Showing vhosts whose certificate needs attention. <a href="/admin/status">Show all</a>`)
	if body := b.do("GET", "/admin/status", nil).Body.String(); strings.Contains(body, "Show all") {
		t.Error("the unfiltered status page offers Show all")
	}

	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{{ID: "v00003", OwnerID: 3, Primary: "ok.example.com", Status: "active", Cert: ops.CertStatus{NotAfter: &later}, Backend: ops.UnitActive, FPM: ops.UnitActive}}, nil
	})
	wantBody(t, b.do("GET", "/admin/status?problems=1", nil).Body.String(), "No vhost has a problem.")
	wantBody(t, b.do("GET", "/admin/status?problems=certs", nil).Body.String(), "No certificate needs attention.")
}

func TestAdminDashboardGroupsUsersAndServer(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("pma.status", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.PMAView{Enabled: true, Current: "5.2.1", Latest: "5.2.2", UpdateAvailable: true}, nil
	})
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, "<h2>Users</h2>", "<h2>Server</h2>",
		`<a class="tile" href="/admin/phpmyadmin"><span class="tile-label">phpMyAdmin</span><span class="tile-text">5.2.1 <span class="badge warn">update available</span></span></a>`)
	users, server := strings.Index(body, "<h2>Users</h2>"), strings.Index(body, "<h2>Server</h2>")
	if owners := strings.Index(body, `<span class="tile-label">Owners</span>`); owners < users || owners > server {
		t.Error("Owners is not under Users")
	}
	if php := strings.Index(body, `<span class="tile-label">PHP versions</span>`); php < server {
		t.Error("PHP versions is not under Server")
	}
	for _, unwanted := range []string{`<a class="button" href="/admin/owners">`, `<a class="button secondary" href="/admin/php">`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the dashboard still has the button %q", unwanted)
		}
	}

	h.agent.on("pma.status", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.PMAView{}, nil })
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<span class="tile-label">phpMyAdmin</span><span class="tile-text"><span class="muted">off</span></span>`)

	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `<span class="tile-label">phpMyAdmin</span>`) {
		t.Error("a locked dashboard shows phpMyAdmin")
	}
}

func TestAdminDashboardShowsDisks(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.disks", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DiskView{
			{Holds: []string{ops.DiskDatabases, ops.DiskVhosts}, Avail: 30 << 30, Size: 200 << 30},
			{Holds: []string{ops.DiskBackups}, Avail: 5 << 30, Size: 100 << 30},
		}, nil
	})
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<div class="tile wide alert"><span class="tile-label">Disks</span>`,
		`<span class="tile-text">Databases and vhost files: 30.0 GB free of 200.0 GB</span><progress class="meter warn" max="100" value="85" title="85% used">85%</progress>`,
		`<span class="tile-text">Backups: 5.0 GB free of 100.0 GB</span><progress class="meter alert" max="100" value="95" title="95% used">95%</progress>`)

	h.agent.on("server.disks", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DiskView{{Holds: []string{ops.DiskDatabases, ops.DiskVhosts, ops.DiskBackups}, Avail: 150 << 30, Size: 200 << 30}}, nil
	})
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<div class="tile wide"><span class="tile-label">Disks</span>`,
		`<span class="tile-text">Databases, vhost files and backups: 150.0 GB free of 200.0 GB</span><progress class="meter" max="100" value="25" title="25% used">`)

	h.agent.on("server.disks", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	if strings.Contains(b.do("GET", "/dashboard", nil).Body.String(), ">Disks<") {
		t.Error("the dashboard shows a Disks tile it could not read")
	}
}

func TestAdminDashboardShowsLoad(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.load", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LoadView{Load: [3]float64{0.42, 1.5, 2.3}, CPUs: 4, MemTotal: 4 << 30, MemAvailable: 1 << 30}, nil
	})
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<div class="tile wide"><span class="tile-label">Load and memory</span>`,
		`<span class="tile-text" title="Averages over 1, 5 and 15 minutes">Load 0.42, 1.50, 2.30 on 4 CPUs</span><progress class="meter" max="100" value="37" title="37% of 4 CPUs over 5 minutes">37%</progress>`,
		`<span class="tile-text">Memory: 1.0 GB available of 4.0 GB</span><progress class="meter" max="100" value="75" title="75% used">75%</progress>`)

	h.agent.on("server.load", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LoadView{Load: [3]float64{9, 4.5, 3}, CPUs: 4, MemTotal: 10 << 30, MemAvailable: 1 << 30}, nil
	})
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<div class="tile wide alert"><span class="tile-label">Load and memory</span>`,
		`<progress class="meter warn" max="100" value="100" title="112% of 4 CPUs over 5 minutes">112%</progress>`,
		`<progress class="meter alert" max="100" value="90" title="90% used">`)

	h.agent.on("server.load", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.LoadView{Load: [3]float64{9, 8, 3}, CPUs: 4, MemTotal: 10 << 30, MemAvailable: 5 << 30}, nil
	})
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<div class="tile wide alert"><span class="tile-label">Load and memory</span>`,
		`<progress class="meter alert" max="100" value="100" title="200% of 4 CPUs over 5 minutes">200%</progress>`)

	h.agent.on("server.load", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	if strings.Contains(b.do("GET", "/dashboard", nil).Body.String(), ">Load and memory<") {
		t.Error("the dashboard shows a load tile it could not read")
	}
}

func TestDashboardHidesItsTitle(t *testing.T) {
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<h1 class="visually-hidden">Dashboard</h1>`)
	if strings.Contains(body, `<h1>Dashboard</h1>`) {
		t.Error("the admin dashboard shows its title")
	}

	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Limits: ops.LimitsView{MaxVhosts: 1}}, nil
	})
	h.agent.on("usage.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerUsage{}, nil })
	o := h.browser()
	o.login("alice", ownerPassword)
	body = o.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<h1 class="visually-hidden">Dashboard</h1>`, `<a class="button" href="/vhosts/new">New vhost</a>`)
	if strings.Contains(body, `<h1>Dashboard</h1>`) {
		t.Error("the owner dashboard shows its title")
	}
}

func singleSiteHarness(t *testing.T, limit int, vhosts ...ops.VhostView) *browser {
	t.Helper()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return vhosts, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd", Limits: ops.LimitsView{MaxVhosts: limit, MaxDatabases: 1}}, nil
	})
	h.agent.on("backup.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.BackupItemView{{VhostID: "v00001", Last: &ops.BackupRecordView{Result: state.BackupFailed}}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	return b
}

func TestSingleSiteDashboard(t *testing.T) {
	shop := ops.VhostView{ID: "v00001", OwnerID: 3, Status: "active", Primary: "shop.example.com"}
	body := singleSiteHarness(t, 1, shop).do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body,
		`<a class="tile wide" href="/vhosts/v00001"><span class="tile-label">Site</span><span class="tile-text">shop.example.com <span class="badge active">active</span></span></a>`,
		`<a class="tile alert" href="/vhosts/v00001?tab=backups"><span class="tile-label">Backups failed</span><span class="tile-value">1</span></a>`)
	for _, unwanted := range []string{`href="/vhosts/new"`, `<span class="tile-label">Vhosts</span>`, `<span class="tile-label">Active</span>`, "Suspended or disabled"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("a single-site dashboard shows %q", unwanted)
		}
	}

	shop.Status, shop.SuspendedBy = "suspended", "owner"
	wantBody(t, singleSiteHarness(t, 1, shop).do("GET", "/dashboard", nil).Body.String(),
		`<span class="tile-text">shop.example.com <span class="badge suspended">disabled</span></span>`)

	body = singleSiteHarness(t, 1).do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<a class="button" href="/vhosts/new">New vhost</a>`, `<span class="tile-label">Vhosts</span><span class="tile-value">0<small> / 1</small>`)
	if strings.Contains(body, `<span class="tile-label">Site</span>`) {
		t.Error("an owner without a site shows a Site tile")
	}
}

func TestOwnerDashboardHidesNewVhostAtTheLimit(t *testing.T) {
	two := []ops.VhostView{{ID: "v00001", OwnerID: 3, Status: "active", Primary: "a.example.com"}, {ID: "v00002", OwnerID: 3, Status: "active", Primary: "b.example.com"}}
	if body := singleSiteHarness(t, 2, two...).do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/vhosts/new"`) {
		t.Error("an owner at the vhost limit is offered New vhost")
	}
	body := singleSiteHarness(t, 3, two...).do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<a class="button" href="/vhosts/new">New vhost</a>`, `<span class="tile-label">Vhosts</span><span class="tile-value">2<small> / 3</small>`)
}
