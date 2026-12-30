package ops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// A collaborator, an owner's user other than the primary user, reaches only the vhosts
// granted to them, whatever the panel sends.
func TestCollaboratorReachesOnlyGrantedVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, primary, _ := activeVhost(t)
	o, err := e.store.GetVhost(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	second := VhostCreateArgs{OwnerID: o.OwnerID, PrimaryDomain: "blog.example.com", PHPVersion: "8.3"}
	if v := runJob(t, web, "vhost.create", primary, second); v.Status != state.JobSucceeded {
		t.Fatalf("create the second vhost: %+v", v)
	}
	primaryKey := newSSHKey(t, "primary")
	if v := runJob(t, web, "access.create", primary, AccessCreateArgs{VhostID: "v00001", Keys: []string{primaryKey}}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create: %+v", v)
	}
	admin := adminSession(t, e, web)
	sync := func(users ...OwnerUserState) {
		t.Helper()
		args := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: o.OwnerID, Primary: 7, Users: append([]OwnerUserState{{ID: 7}}, users...)}}}
		if err := web.Call(ctx, "owner.users.sync", nil, "", args, nil); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(ids ...string) {
		t.Helper()
		args := OwnerUserGrantsArgs{OwnerUserArgs: OwnerUserArgs{OwnerID: o.OwnerID, UserID: 8, Username: "bob"}, VhostIDs: ids}
		if err := web.Call(ctx, "owner.user.grants.set", admin, "", args, nil); err != nil {
			t.Fatal(err)
		}
	}
	bob := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.OwnerID}
	listed := func(a *api.Actor) []string {
		t.Helper()
		var vs []VhostView
		if err := web.Call(ctx, "vhost.list", a, "", VhostListArgs{}, &vs); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, v := range vs {
			ids = append(ids, v.ID)
		}
		return ids
	}

	sync(OwnerUserState{ID: 8})
	if got := listed(bob); len(got) != 0 {
		t.Errorf("a collaborator without grants lists %v", got)
	}
	if got := listed(primary); len(got) != 2 {
		t.Errorf("the primary user lists %v", got)
	}
	wantCode(t, web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)

	grant("v00001")
	var grants []UserGrants
	if err := web.Call(ctx, "owner.grants", admin, "", OwnerIDArgs{OwnerID: o.OwnerID}, &grants); err != nil || len(grants) != 1 ||
		grants[0].UserID != 8 || len(grants[0].VhostIDs) != 1 || grants[0].VhostIDs[0] != "v00001" {
		t.Errorf("owner.grants = %+v, %v", grants, err)
	}
	wantCode(t, web.Call(ctx, "owner.grants", primary, "", OwnerIDArgs{OwnerID: o.OwnerID}, nil), api.CodeForbidden)
	if got := listed(bob); len(got) != 1 || got[0] != "v00001" {
		t.Errorf("with v00001 granted the collaborator lists %v", got)
	}
	if err := web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, &VhostDetail{}); err != nil {
		t.Errorf("vhost.get on a granted vhost: %v", err)
	}
	for op, args := range map[string]any{
		"vhost.get": VhostIDArgs{VhostID: "v00002"},
		"pma.login": VhostIDArgs{VhostID: "v00002"},
		"db.info":   VhostIDArgs{VhostID: "v00002"},
	} {
		wantCode(t, web.Call(ctx, op, bob, "", args, nil), api.CodeNotFound)
	}
	for op, args := range map[string]any{
		"vhost.create":    second,
		"access.password": AccessPasswordArgs{VhostID: "v00001", Password: "a long enough password"},
		"owner.get":       OwnerIDArgs{OwnerID: o.OwnerID},
		"usage.get":       UsageArgs{OwnerID: o.OwnerID},
	} {
		wantCode(t, web.Call(ctx, op, bob, "", args, nil), api.CodeForbidden)
	}
	var certs []VhostCert
	if err := web.Call(ctx, "cert.summary", bob, "", VhostListArgs{}, &certs); err != nil || len(certs) != 1 || certs[0].VhostID != "v00001" {
		t.Errorf("cert.summary = %+v, %v", certs, err)
	}
	var items []BackupItemView
	if err := web.Call(ctx, "backup.summary", bob, "", VhostListArgs{}, &items); err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.VhostID != "v00001" {
			t.Errorf("backup.summary shows %+v", it)
		}
	}

	bobKey := newSSHKey(t, "bob")
	if err := web.Call(ctx, "access.key.add", bob, "", AccessKeyArgs{Account: "v00001", PublicKey: bobKey}, nil); err != nil {
		t.Fatal(err)
	}
	if got := authorizedKeys(t, e); !strings.Contains(got, bobKey) || !strings.Contains(got, primaryKey) {
		t.Errorf("authorized_keys = %q", got)
	}
	wantCode(t, web.Call(ctx, "access.key.remove", bob, "", AccessKeyArgs{Account: "v00001", PublicKey: primaryKey}, nil), api.CodeForbidden)

	// Every session on an account runs as its one UID, so dropping a key ends them all.
	const endSessions = "/usr/bin/pkill --uid 1000000001 --exact sshd|sshd-session"
	ended := func(mark int) bool { return slices.Contains(e.run.Commands()[mark:], endSessions) }

	mark := len(e.run.Calls())
	sync(OwnerUserState{ID: 8, Disabled: true})
	if got := authorizedKeys(t, e); strings.Contains(got, bobKey) || !strings.Contains(got, primaryKey) {
		t.Errorf("authorized_keys with the collaborator disabled = %q", got)
	}
	if !ended(mark) {
		t.Error("disabling the collaborator left their SSH sessions open")
	}
	wantCode(t, web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeForbidden)
	mark = len(e.run.Calls())
	sync(OwnerUserState{ID: 8})
	if got := authorizedKeys(t, e); !strings.Contains(got, bobKey) {
		t.Errorf("authorized_keys with the collaborator enabled again = %q", got)
	}
	if ended(mark) {
		t.Error("enabling the collaborator ended SSH sessions")
	}
	mark = len(e.run.Calls())
	sync(OwnerUserState{ID: 8})
	if ended(mark) {
		t.Error("a sync that changed nothing ended SSH sessions")
	}

	mark = len(e.run.Calls())
	grant()
	if got := authorizedKeys(t, e); strings.Contains(got, bobKey) {
		t.Errorf("authorized_keys after taking the vhost back = %q", got)
	}
	if !ended(mark) {
		t.Error("taking the vhost back left the collaborator's SSH sessions open")
	}
	grant("v00001")
	if err := web.Call(ctx, "access.key.add", bob, "", AccessKeyArgs{Account: "v00001", PublicKey: bobKey}, nil); err != nil {
		t.Fatal(err)
	}
	mark = len(e.run.Calls())
	sync()
	if got := authorizedKeys(t, e); strings.Contains(got, bobKey) || !strings.Contains(got, primaryKey) {
		t.Errorf("authorized_keys after removing the collaborator = %q", got)
	}
	if !ended(mark) {
		t.Error("removing the collaborator left their SSH sessions open")
	}
	wantCode(t, web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeForbidden)

	acting := &api.Actor{UserID: 1, Role: api.RoleOwner, OwnerID: o.OwnerID, ImpersonatedBy: 1}
	if err := web.Call(ctx, "owner.get", acting, "", OwnerIDArgs{OwnerID: o.OwnerID}, &OwnerView{}); err != nil {
		t.Errorf("an admin acting as the owner: %v", err)
	}
}

// The owner's primary user grants and takes back the owner's vhosts as an admin does.
func TestPrimaryUserGrantsSites(t *testing.T) {
	ctx := context.Background()
	e, web, primary, _ := activeVhost(t)
	o, err := e.store.GetVhost(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.store.CreateOwner(ctx, "Other", state.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := e.store.CreateVhost(ctx, other.ID, "8.3", "other.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	primaryKey := newSSHKey(t, "primary")
	if v := runJob(t, web, "access.create", primary, AccessCreateArgs{VhostID: "v00001", Keys: []string{primaryKey}}); v.Status != state.JobSucceeded {
		t.Fatalf("access.create: %+v", v)
	}
	sync := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: o.OwnerID, Primary: 7, Users: []OwnerUserState{{ID: 7}, {ID: 8}}}}}
	if err := web.Call(ctx, "owner.users.sync", nil, "", sync, nil); err != nil {
		t.Fatal(err)
	}
	bob := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.OwnerID}
	sites := func(ids ...string) OwnUserSitesArgs {
		return OwnUserSitesArgs{OwnUserArgs: OwnUserArgs{UserID: 8, Username: "bob", By: "alice"}, VhostIDs: ids}
	}
	notices := func() int {
		t.Helper()
		events, err := e.store.ListEvents(ctx, 0, 1000)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range events {
			if ev.Kind == state.EventOwnerUsers && ev.OwnerID == o.OwnerID && ev.Message == "alice changed which sites bob reaches" {
				n++
			}
		}
		return n
	}
	reads := func(want ...string) {
		t.Helper()
		var grants []UserGrants
		if err := web.Call(ctx, "owner.users.grants", primary, "", struct{}{}, &grants); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, g := range grants {
			if g.UserID != 8 {
				t.Errorf("grants of user %d", g.UserID)
			}
			got = append(got, g.VhostIDs...)
		}
		if !slices.Equal(got, want) {
			t.Errorf("owner.users.grants = %v, want %v", got, want)
		}
	}

	reads()
	if err := web.Call(ctx, "owner.users.sites", primary, "", sites("v00001"), nil); err != nil {
		t.Fatal(err)
	}
	reads("v00001")
	if err := web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, &VhostDetail{}); err != nil {
		t.Errorf("the collaborator cannot read the granted vhost: %v", err)
	}
	if n := notices(); n != 1 {
		t.Errorf("%d notices after a grant, want 1", n)
	}
	if err := web.Call(ctx, "owner.users.sites", primary, "", sites("v00001", "v00001"), nil); err != nil {
		t.Fatal(err)
	}
	if n := notices(); n != 1 {
		t.Errorf("%d notices after saving the same sites, want 1", n)
	}

	// Nobody but the primary user in person, and only the owner's own vhosts and collaborators.
	for _, who := range []*api.Actor{bob, {UserID: 7, Role: api.RoleOwner, OwnerID: o.OwnerID, ImpersonatedBy: 1}, adminSession(t, e, web)} {
		if err := web.Call(ctx, "owner.users.sites", who, "", sites(), nil); err == nil {
			t.Errorf("%+v changed a collaborator's sites", who)
		}
		if err := web.Call(ctx, "owner.users.grants", who, "", struct{}{}, nil); err == nil {
			t.Errorf("%+v read the collaborators' sites", who)
		}
	}
	wantCode(t, web.Call(ctx, "owner.users.sites", primary, "", sites(fmt.Sprintf("v%05d", foreign.N)), nil), api.CodeNotFound)
	wantCode(t, web.Call(ctx, "owner.users.sites", primary, "", sites("v1; id"), nil), api.CodeInvalidArgument)
	self := OwnUserSitesArgs{OwnUserArgs: OwnUserArgs{UserID: 7, Username: "alice", By: "alice"}, VhostIDs: []string{}}
	wantCode(t, web.Call(ctx, "owner.users.sites", primary, "", self, nil), api.CodeNotFound)
	reads("v00001")

	bobKey := newSSHKey(t, "bob")
	if err := web.Call(ctx, "access.key.add", bob, "", AccessKeyArgs{Account: "v00001", PublicKey: bobKey}, nil); err != nil {
		t.Fatal(err)
	}
	mark := len(e.run.Calls())
	if err := web.Call(ctx, "owner.users.sites", primary, "", sites(), nil); err != nil {
		t.Fatal(err)
	}
	reads()
	if got := authorizedKeys(t, e); strings.Contains(got, bobKey) || !strings.Contains(got, primaryKey) {
		t.Errorf("authorized_keys after taking the vhost back = %q", got)
	}
	if !slices.Contains(e.run.Commands()[mark:], "/usr/bin/pkill --uid 1000000001 --exact sshd|sshd-session") {
		t.Error("taking the vhost back left the collaborator's SSH sessions open")
	}
	wantCode(t, web.Call(ctx, "vhost.get", bob, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
	if n := notices(); n != 2 {
		t.Errorf("%d notices after taking the vhost back, want 2", n)
	}
	entries, err := e.store.ListAudit(ctx, 0, 0, 50)
	if err != nil || !slices.ContainsFunc(entries, func(a state.AuditEntry) bool { return a.Op == "owner.users.sites" && a.Result == "ok" }) {
		t.Errorf("no audit entry for the change: %v", err)
	}
}

// A collaborator sees only the jobs they started.
func TestCollaboratorSeesOnlyTheirJobs(t *testing.T) {
	ctx := context.Background()
	e, web, primary, _ := activeVhost(t)
	o, err := e.store.GetVhost(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	args := OwnerUsersSyncArgs{Owners: []OwnerUsersSync{{OwnerID: o.OwnerID, Primary: 7, Users: []OwnerUserState{{ID: 7}, {ID: 8}}}}}
	if err := web.Call(ctx, "owner.users.sync", nil, "", args, nil); err != nil {
		t.Fatal(err)
	}
	var job api.JobResult
	if err := web.Call(ctx, "access.create", primary, "", AccessCreateArgs{VhostID: "v00001", Password: "a long enough password"}, &job); err != nil {
		t.Fatal(err)
	}
	bob := &api.Actor{UserID: 8, Role: api.RoleOwner, OwnerID: o.OwnerID}
	wantCode(t, web.Call(ctx, "job.get", bob, "", map[string]string{"job_id": job.JobID}, nil), api.CodeNotFound)
	if err := web.Call(ctx, "job.get", primary, "", map[string]string{"job_id": job.JobID}, nil); err != nil {
		t.Errorf("the primary user cannot see their own job: %v", err)
	}
}

func TestOwnerUserCreateKeepsToTheCollaboratorLimit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	one := 1
	var created OwnerCreated
	if err := web.Call(ctx, "owner.create", admin, "", OwnerCreateArgs{Name: "Acme Ltd", Limits: LimitsArgs{MaxCollaborators: &one}}, &created); err != nil {
		t.Fatal(err)
	}
	id := created.OwnerID
	create := func(name string) error {
		t.Helper()
		return web.Call(ctx, "owner.user.create", admin, "", OwnerUserCreateArgs{OwnerID: id, Username: name}, nil)
	}
	sync := func(ids ...int64) {
		t.Helper()
		users := make([]state.OwnerUser, len(ids))
		for i, uid := range ids {
			users[i] = state.OwnerUser{ID: uid}
		}
		if err := e.store.SyncOwnerUsers(ctx, id, ids[0], users); err != nil {
			t.Fatal(err)
		}
	}

	sync(10)
	if err := create("bob"); err != nil {
		t.Errorf("a first collaborator within the limit: %v", err)
	}
	sync(10, 11)
	err := create("carol")
	wantCode(t, err, api.CodeLimitExceeded)
	if err == nil || !strings.Contains(err.Error(), "collaborator limit reached (1)") {
		t.Errorf("refusal = %v", err)
	}

	l, err := e.store.GetLimits(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	l.MaxCollaborators = 2
	if err := e.store.SetLimits(ctx, id, l); err != nil {
		t.Fatal(err)
	}
	if err := create("carol"); err != nil {
		t.Errorf("a collaborator after the limit was raised: %v", err)
	}

	var view OwnerView
	if err := web.Call(ctx, "owner.get", admin, "", OwnerIDArgs{OwnerID: id}, &view); err != nil {
		t.Fatal(err)
	}
	if view.Limits.MaxCollaborators != 2 {
		t.Errorf("owner.get collaborator limit = %d, want 2", view.Limits.MaxCollaborators)
	}
	for _, bad := range []int{-1, maxCount + 1} {
		wantCode(t, web.Call(ctx, "owner.limits.set", admin, "", OwnerLimitsArgs{OwnerID: id, Limits: LimitsArgs{MaxCollaborators: &bad}}, nil), api.CodeInvalidArgument)
	}
}
