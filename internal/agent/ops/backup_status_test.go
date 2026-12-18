package ops

import (
	"context"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func init() { agent.AwaitInterval = time.Millisecond }

func TestBackupOpsAreForAdminsAndRoot(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	for _, op := range []string{"backup.status", "backup.location", "backup.plans"} {
		wantCode(t, web.Call(ctx, op, nil, "", struct{}{}, nil), api.CodeInvalidArgument)
		wantCode(t, web.Call(ctx, op, owner, "", struct{}{}, nil), api.CodeForbidden)
	}
	wantCode(t, web.Call(ctx, "backup.run", owner, "", BackupRunArgs{VhostID: "v00001"}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "backup.list", owner, "", BackupListArgs{VhostID: ServerBackupDir}, nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "backup.plan.add", owner, "", nightlyArgs(), nil), api.CodeForbidden)
	wantCode(t, web.Call(ctx, "backup.restore-accounts", nil, "", struct{}{}, nil), api.CodeForbidden)

	wantCode(t, web.Call(ctx, "backup.status", &api.Actor{UserID: 1, Role: api.RoleAdmin}, "", struct{}{}, nil), api.CodeForbidden)
	admin := adminSession(t, e, web)
	if err := web.Call(ctx, "backup.status", admin, "", struct{}{}, &BackupStatusView{}); err != nil {
		t.Errorf("backup.status as an admin: %v", err)
	}
	if err := web.Call(ctx, "backup.plan.add", admin, "", nightlyArgs(), nil); err != nil {
		t.Errorf("backup.plan.add as an admin: %v", err)
	}
	if err := e.client(0).Call(ctx, "backup.status", nil, "", struct{}{}, &BackupStatusView{}); err != nil {
		t.Errorf("backup.status as root: %v", err)
	}
}

func TestBackupStatus(t *testing.T) {
	ctx := context.Background()
	e := backupEnv(t)
	root := e.client(0)
	nightly := nightlyArgs()
	server := BackupPlanArgs{Name: "server", Schedule: "weekly on Sun at 04:00", Keep: 4, Server: true, Enabled: true}
	paused := nightlyArgs()
	paused.Name, paused.Enabled = "paused", false
	for _, a := range []BackupPlanArgs{nightly, server, paused} {
		if err := root.Call(ctx, "backup.plan.add", nil, "", a, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Await(ctx, "backup.plan.run", nil, "", BackupPlanNameArgs{Name: "nightly"}, nil); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Minute)
	e.host.DiskSpace = func(string) (uint64, uint64, error) { return 10 << 30, 100 << 30, nil }
	if err := root.Await(ctx, "backup.run", nil, "", BackupRunArgs{VhostID: "v00001"}, nil); err == nil {
		t.Fatal("a backup below the floor ran")
	}

	var st BackupStatusView
	if err := root.Call(ctx, "backup.status", nil, "", struct{}{}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Location != "/var/backups/paddock" || st.FloorPct != 15 || st.Avail != 10<<30 || st.Size != 100<<30 {
		t.Errorf("location = %+v, avail %d of %d", st.BackupLocationView, st.Avail, st.Size)
	}
	if len(st.Plans) != 3 || !st.Plans[0].Next.Equal(time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)) || !st.Plans[1].Next.IsZero() {
		t.Errorf("plans = %+v", st.Plans)
	}
	if len(st.Items) != 2 {
		t.Fatalf("items = %+v", st.Items)
	}
	v, srv := st.Items[0], st.Items[1]
	if v.VhostID != "v00001" || v.Primary != "shop.example.com" || v.Owner != "acme" || len(v.Plans) != 1 || v.Plans[0] != "nightly" {
		t.Errorf("vhost item = %+v", v)
	}
	if v.Last == nil || v.Last.Result != state.BackupFailed || v.Last.Plan != "" || v.LastOK.IsZero() {
		t.Errorf("vhost backups: last %+v, last ok %v", v.Last, v.LastOK)
	}
	if srv.VhostID != ServerBackupDir || len(srv.Plans) != 1 || srv.Plans[0] != "server" || srv.Last != nil {
		t.Errorf("server item = %+v", srv)
	}

	var list []BackupRecordView
	if err := root.Call(ctx, "backup.list", nil, "", BackupListArgs{VhostID: "v00001"}, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[1].Plan != "nightly" || list[1].Result != state.BackupOK || list[1].Folder != "v00001/20261117-120000" {
		t.Errorf("list = %+v", list)
	}
	if err := root.Call(ctx, "backup.plan.remove", nil, "", BackupPlanNameArgs{Name: "nightly"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := root.Call(ctx, "backup.list", nil, "", BackupListArgs{VhostID: "v00001"}, &list); err != nil || list[1].Plan != "a removed plan" {
		t.Errorf("list after removing the plan = %+v, %v", list, err)
	}
	if err := root.Call(ctx, "backup.list", nil, "", BackupListArgs{VhostID: ServerBackupDir}, &list); err != nil || len(list) != 0 {
		t.Errorf("server list = %+v, %v", list, err)
	}
	wantCode(t, root.Call(ctx, "backup.list", nil, "", BackupListArgs{VhostID: "../x"}, nil), api.CodeInvalidArgument)
}

func TestRecordViewCarriesSize(t *testing.T) {
	b := state.Backup{Result: state.BackupOK, BackupStats: state.BackupStats{Files: 3, Linked: 2, Bytes: 10, Size: 900}}
	if v := recordView(b, nil); v.Size != 900 || v.Bytes != 10 {
		t.Errorf("record = %+v", v)
	}
}
