package ops

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/mariadb"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/system"
)

const xfsReport = "report -p -N -n -b"

// scriptUsage makes the next measurement report diskMB of files and dbMB of databases for
// vhost 1.
func scriptUsage(e *env, diskMB, dbMB int64) {
	e.run.OnFunc(func(argv []string) bool { return len(argv) > 3 && argv[3] == xfsReport }).
		Return(system.Result{Stdout: fmt.Appendf(nil, "#1  %d  0  102400  00 [--------]\n", diskMB*1024)}, nil).Times(1)
	e.run.OnCall(func(c system.Call) bool { return string(c.Stdin) == mariadb.AllDatabaseSizes() }).
		Return(system.Result{Stdout: fmt.Appendf(nil, "v00001_app\t%d\n", dbMB<<20)}, nil).Times(1)
}

func eventKinds(t *testing.T, e *env) []state.EventKind {
	t.Helper()
	events, err := e.store.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []state.EventKind
	for _, ev := range events {
		kinds = append(kinds, ev.Kind)
	}
	return kinds
}

// sqlSince returns the stdin of every mariadb call after mark.
func sqlSince(e *env, mark int) []string {
	var out []string
	for _, c := range e.run.Calls()[mark:] {
		if c.Argv[0] == "/usr/bin/mariadb" && string(c.Stdin) != mariadb.AllDatabaseSizes() {
			out = append(out, string(c.Stdin))
		}
	}
	return out
}

func TestQuotaWarningAndEnforcement(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	l := multiSiteLimits()
	l.DiskMB = 100
	if err := e.store.SetLimits(ctx, owner.OwnerID, l); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "db.create", owner, "", DBArgs{VhostID: "v00001", Suffix: "app"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, u := range []DBUserCreateArgs{{VhostID: "v00001", Suffix: "rw", Grants: mariadb.PrivilegesAll}, {VhostID: "v00001", Suffix: "ro", Grants: mariadb.PrivilegesRead}} {
		if err := web.Call(ctx, "dbuser.create", owner, "", u, nil); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(diskMB, dbMB int64) int {
		t.Helper()
		scriptUsage(e, diskMB, dbMB)
		mark := len(e.run.Calls())
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatalf("scan at %d+%d MB: %v", diskMB, dbMB, err)
		}
		return mark
	}

	scan(50, 10)
	if kinds := eventKinds(t, e); len(kinds) != 0 {
		t.Errorf("events at 60%% = %v", kinds)
	}

	scan(85, 10)
	if kinds := eventKinds(t, e); !slices.Equal(kinds, []state.EventKind{state.EventQuotaWarning}) {
		t.Errorf("events at 95%% = %v", kinds)
	}

	mark := scan(95, 10)
	if kinds := eventKinds(t, e); !slices.Equal(kinds, []state.EventKind{state.EventQuotaWarning, state.EventQuotaExceeded}) {
		t.Errorf("events at 105%% = %v", kinds)
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/xfs_quota -x -c limit -p bhard=97280k 1 /srv/www") {
		t.Errorf("files not frozen: %q", e.run.Commands()[mark:])
	}
	revoked := sqlSince(e, mark)
	want := []string{
		"REVOKE INSERT, UPDATE, CREATE ON `v00001\\_app`.* FROM 'v00001'@'localhost';\n",
		"REVOKE INSERT, UPDATE, CREATE ON `v00001\\_%`.* FROM 'v00001_rw'@'localhost';\n",
	}
	if !slices.Equal(revoked, want) {
		t.Errorf("revokes:\n got %q\nwant %q", revoked, want)
	}

	mark = scan(99, 10)
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("repeat scan over the limit added events: %v", kinds)
	}
	if got := sqlSince(e, mark); len(got) != 0 {
		t.Errorf("repeat scan changed grants: %q", got)
	}

	var usage OwnerUsage
	scriptUsage(e, 99, 10)
	if err := web.Call(ctx, "usage.get", owner, "", UsageArgs{VhostID: "v00001"}, &usage); err != nil {
		t.Fatal(err)
	}
	if usage.TotalBytes != 109<<20 || usage.LimitBytes != 100<<20 || len(usage.Vhosts) != 1 || usage.Vhosts[0].DBBytes != 10<<20 {
		t.Errorf("usage = %+v", usage)
	}

	mark = scan(40, 10)
	if kinds := eventKinds(t, e); !slices.Equal(kinds[2:], []state.EventKind{state.EventQuotaCleared}) {
		t.Errorf("events after cleanup = %v", kinds)
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/sbin/xfs_quota -x -c limit -p bhard=100m 1 /srv/www") {
		t.Errorf("disk limit not restored: %q", e.run.Commands()[mark:])
	}
	if got := sqlSince(e, mark); len(got) != 2 || !strings.HasPrefix(got[0], "GRANT INSERT, UPDATE, CREATE") {
		t.Errorf("grants not restored: %q", got)
	}
	if q, _ := e.store.GetQuotaState(ctx, owner.OwnerID); q.Warned || q.Enforced {
		t.Errorf("quota state after cleanup = %+v", q)
	}
}

func TestUsageScoping(t *testing.T) {
	ctx := context.Background()
	_, web, owner, _ := activeVhost(t)
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "usage.get", stranger, "", UsageArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
	wantCode(t, web.Call(ctx, "usage.get", stranger, "", UsageArgs{OwnerID: owner.OwnerID}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "usage.get", owner, "", UsageArgs{}, nil), api.CodeInvalidArgument)
}

func TestParseProjectReport(t *testing.T) {
	got, err := parseProjectReport([]byte("#0  0  0  0  00 [--------]\n#12  2048  0  1048576  00 [--------]\n\nnoise\n"))
	if err != nil || got[12] != 2048*1024 || got[0] != 0 {
		t.Errorf("parseProjectReport = %v, %v", got, err)
	}
	if _, err := parseProjectReport([]byte("#x 1\n")); err == nil {
		t.Error("bad project accepted")
	}
}

func TestCertExpiryEvents(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	if err := e.store.SetCert(ctx, 1, state.Cert{Source: state.CertUpload, NotAfter: e.now.Add(5 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		scriptUsage(e, 1, 0)
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	if kinds := eventKinds(t, e); !slices.Equal(kinds, []state.EventKind{state.EventCertExpiring}) {
		t.Errorf("events = %v, want one expiry warning a day", kinds)
	}
	e.now = e.now.Add(25 * time.Hour)
	scriptUsage(e, 1, 0)
	if err := ScanUsage(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("events a day later = %v", kinds)
	}
}

func TestCertFailureEvents(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	domains := []MDDomain{{Name: "shop.example.com", Errors: 2, Error: "urn:ietf:params:acme:error:dns"}}
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return domains, nil }
	scan := func() {
		t.Helper()
		scriptUsage(e, 1, 0)
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	scan()
	events, err := e.store.ListEvents(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != state.EventCertFailed || events[0].VhostN != 1 ||
		events[0].Message != "certificate of v00001 could not be obtained: urn:ietf:params:acme:error:dns" {
		t.Fatalf("events = %+v, want one failure a day", events)
	}
	e.now = e.now.Add(25 * time.Hour)
	scan()
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("events a day later = %v", kinds)
	}

	// A staged certificate is a renewal that worked; the agent activates it.
	e.now = e.now.Add(25 * time.Hour)
	domains = []MDDomain{{Name: "shop.example.com", Errors: 1, Staged: true}}
	scan()
	domains = []MDDomain{{Name: "shop.example.com"}}
	e.now = e.now.Add(25 * time.Hour)
	scan()
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("events without errors = %v", kinds)
	}

	// An uploaded certificate is not mod_md's to obtain.
	if err := e.store.SetCert(ctx, 1, state.Cert{Source: state.CertUpload, NotAfter: e.now.Add(90 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	domains = []MDDomain{{Name: "shop.example.com", Errors: 3, Error: "stale"}}
	e.now = e.now.Add(25 * time.Hour)
	scan()
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("events for an uploaded certificate = %v", kinds)
	}
}

func TestCertFailureWithoutDetail(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", Errors: 4, Error: strings.Repeat("x", 500)}}, nil
	}
	scriptUsage(e, 1, 0)
	if err := ScanUsage(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	events, _ := e.store.ListEvents(ctx, 0, 100)
	if len(events) != 1 || len(events[0].Message) > 300 || !strings.HasSuffix(events[0].Message, "…") {
		t.Errorf("a long mod_md error is not shortened: %+v", events)
	}
}

func TestPHPEndEvents(t *testing.T) {
	ctx := context.Background()
	e, _, owner, _ := activeVhost(t)
	if err := e.store.AddPHPVersion(ctx, "8.2"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetVhostPHP(ctx, 1, "8.2"); err != nil {
		t.Fatal(err)
	}
	scan := func() []state.Event {
		t.Helper()
		scriptUsage(e, 1, 0)
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
		events, err := e.store.ListEvents(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		return events
	}

	// 8.2's fixes end on 2026-12-31: more than 90 days after 2026-09-01.
	e.now = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	if events := scan(); len(events) != 0 {
		t.Fatalf("events four months ahead = %+v", events)
	}

	e.now = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	events := scan()
	want := []state.Event{
		{Kind: state.EventPHPEnding, OwnerID: owner.OwnerID, VhostN: 1,
			Message: "v00001 runs PHP 8.2, which gets security fixes until 2026-12-31; switch it to a newer version"},
		{Kind: state.EventPHPEnding,
			Message: "PHP 8.2 gets security fixes until 2026-12-31; move its vhosts to a newer version and remove it"},
	}
	if len(events) != len(want) {
		t.Fatalf("events = %+v", events)
	}
	for i, ev := range events {
		if ev.Kind != want[i].Kind || ev.OwnerID != want[i].OwnerID || ev.VhostN != want[i].VhostN || ev.Message != want[i].Message {
			t.Errorf("event %d = %+v, want %+v", i, ev, want[i])
		}
	}

	e.now = e.now.Add(29 * 24 * time.Hour)
	if events := scan(); len(events) != 2 {
		t.Errorf("events within the month = %d, want no repeats", len(events))
	}

	// After the last day the message changes, so it is sent at once.
	e.now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	events = scan()
	if len(events) != 4 || events[2].Message != "v00001 runs PHP 8.2, which stopped getting security fixes after 2026-12-31; switch it to a newer version" ||
		events[3].Message != "PHP 8.2 stopped getting security fixes after 2026-12-31; move its vhosts to a newer version and remove it" {
		t.Errorf("events after the end = %+v", events[2:])
	}

	// A vhost that moved on stops hearing about it; the admins keep hearing while 8.2 is installed.
	if err := e.store.SetVhostPHP(ctx, 1, "8.4"); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(31 * 24 * time.Hour)
	events = scan()
	if len(events) != 5 || events[4].OwnerID != 0 {
		t.Errorf("events after the switch = %+v", events[4:])
	}
}

// mod_md stages a renewed certificate until the front Apache reloads, and its notify command
// cannot reach the agent, so the agent reloads once per finished renewal.
func TestActivateCertsReloadsOncePerRenewal(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	run := "Thu, 19 Nov 2026 19:34:36 GMT"
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", Staged: true, RenewalRun: run}, {Name: "other.example.com"}}, nil
	}
	reloads := func() int {
		n := 0
		for _, c := range e.run.Commands() {
			if c == "/usr/bin/systemctl reload httpd.service" {
				n++
			}
		}
		return n
	}
	before := reloads()
	for range 2 {
		if err := ActivateCerts(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	if reloads() != before+1 {
		t.Errorf("one finished renewal reloaded the front %d times", reloads()-before)
	}
	if kinds := eventKinds(t, e); !slices.Equal(kinds, []state.EventKind{state.EventCertRenewed}) {
		t.Errorf("events = %v, want one renewal", kinds)
	}

	run = "Mon, 18 Jan 2027 19:34:36 GMT"
	if err := ActivateCerts(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if reloads() != before+2 {
		t.Errorf("a later renewal did not reload the front: %d reloads", reloads()-before)
	}
}

func TestEventsListAndSources(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	if v := runJob(t, web, "access.create", owner, AccessCreateArgs{VhostID: "v00001", Keys: []string{newSSHKey(t, "k")}}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	if err := e.client(0).Call(ctx, "front.md-renewed", nil, "", MDRenewedArgs{Domains: []string{"shop.example.com", "unknown.example.com"}}, nil); err != nil {
		t.Fatal(err)
	}
	e.run.On("/usr/sbin/apachectl").Fail("Syntax error").Times(1)
	wantCode(t, web.Call(ctx, "cert.upload", owner, "", func() CertUploadArgs {
		chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
		return CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}
	}(), nil), api.CodeApplyFailed)

	var page EventsPage
	if err := web.Call(ctx, "events.list", nil, "", EventsListArgs{Since: 0, Limit: 2}, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 2 || page.Events[0].Kind != state.EventSSHKeyAdded || page.Events[1].Kind != state.EventCertRenewed {
		t.Errorf("first page = %+v", page.Events)
	}
	var rest EventsPage
	if err := web.Call(ctx, "events.list", nil, "", EventsListArgs{Since: page.Next}, &rest); err != nil {
		t.Fatal(err)
	}
	if len(rest.Events) != 1 || rest.Events[0].Kind != state.EventApplyFailed || rest.Events[0].OwnerID != owner.OwnerID ||
		!strings.HasPrefix(rest.Events[0].Message, "cert.upload: ") {
		t.Errorf("second page = %+v", rest.Events)
	}
	wantCode(t, web.Call(ctx, "events.list", owner, "", EventsListArgs{}, nil), api.CodeForbidden)
}

func TestNoCertEventsForSuspendedVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, _, _ := activeVhost(t)
	if err := e.store.SetCert(ctx, 1, state.Cert{Source: state.CertUpload, NotAfter: e.now.Add(5 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if v := runJob(t, web, "vhost.suspend", adminSession(t, e, web), VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	scriptUsage(e, 1, 0)
	if err := ScanUsage(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if kinds := eventKinds(t, e); slices.Contains(kinds, state.EventCertExpiring) {
		t.Errorf("events = %v, want no expiry warning for a suspended vhost", kinds)
	}
}

func TestDiskAlerts(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	free := map[string]uint64{"/srv": 50 << 30, "/var/backups/paddock": 50 << 30}
	e.host.DiskSpace = func(p string) (uint64, uint64, error) {
		if p == "/var/lib/mysql" {
			p = "/srv"
		}
		if f, ok := free[p]; ok {
			return f, 100 << 30, nil
		}
		return 0, 0, errors.New("no such file or directory")
	}
	e.host.DiskDevice = func(p string) (uint64, error) {
		if p == "/var/backups/paddock" {
			return 2, nil
		}
		return 1, nil
	}
	var seen int
	scan := func(vhosts, backups uint64) []state.Event {
		t.Helper()
		free["/srv"], free["/var/backups/paddock"] = vhosts, backups
		scriptUsage(e, 1, 0)
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
		events, err := e.store.ListEvents(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		fresh := events[seen:]
		seen = len(events)
		return fresh
	}
	want := func(step string, got []state.Event, kinds []state.EventKind, messages ...string) {
		t.Helper()
		if len(got) != len(messages) {
			t.Fatalf("%s: events = %+v, want %q", step, got, messages)
		}
		for i, ev := range got {
			if ev.Kind != kinds[i] || ev.Message != messages[i] || ev.OwnerID != 0 || ev.VhostN != 0 {
				t.Errorf("%s: event %d = %+v, want %s %q for admins", step, i, ev, kinds[i], messages[i])
			}
		}
	}

	want("half full", scan(50<<30, 50<<30), nil)
	want("90 % full", scan(10<<30, 50<<30), []state.EventKind{state.EventDiskFull},
		"disk with databases and vhost files is 90% full: 10.0 GB free of 100.0 GB")
	want("still 90 % full", scan(9<<30, 50<<30), nil)
	want("95 % full", scan(5<<30, 3<<30), []state.EventKind{state.EventDiskFull, state.EventDiskFull},
		"disk with databases and vhost files is 95% full: 5.0 GB free of 100.0 GB",
		"disk with backups is 97% full: 3.0 GB free of 100.0 GB")
	want("down to 88 %", scan(12<<30, 3<<30), nil)
	want("back over 95 %", scan(4<<30, 3<<30), nil)
	want("under 85 %", scan(16<<30, 3<<30), []state.EventKind{state.EventDiskCleared},
		"disk with databases and vhost files is down to 84% full: 16.0 GB free of 100.0 GB")
	want("full again", scan(10<<30, 3<<30), []state.EventKind{state.EventDiskFull},
		"disk with databases and vhost files is 90% full: 10.0 GB free of 100.0 GB")

	// An alert stored before databases were listed first still counts for the same disk.
	if err := e.store.SetDiskAlerts(ctx, map[string]int{"vhosts,databases": 1, "backups": 2}); err != nil {
		t.Fatal(err)
	}
	want("alert saved in the old order", scan(10<<30, 3<<30), nil)
}
