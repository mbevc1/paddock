package ops

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
)

// A vhost on the panel's hostname would be sent the panel's session cookies, which browsers send
// whatever the port. phpMyAdmin's hostname is kept from vhosts by the domains trigger.
func TestPanelAndPMAHostnamesAreReserved(t *testing.T) {
	ctx := context.Background()
	e, web, owner, o := vhostEnv(t)
	e.host.PanelHost = "panel.example.com"
	if err := e.store.SetPMASite(ctx, false, "db.panel.example.com", "panel.example.com", ""); err != nil {
		t.Fatal(err)
	}
	for _, args := range []VhostCreateArgs{
		{OwnerID: o.ID, PrimaryDomain: "panel.example.com", PHPVersion: "8.3"},
		{OwnerID: o.ID, PrimaryDomain: "shop.example.com", Aliases: []string{"PANEL.example.com"}, PHPVersion: "8.3"},
		{OwnerID: o.ID, PrimaryDomain: "panel.example.com", Redirect: &RedirectArgs{URL: "https://new.example.com/", Code: 301}},
	} {
		wantJobError(t, runJob(t, web, "vhost.create", owner, args), api.CodeInvalidArgument)
	}
	wantJobError(t, runJob(t, web, "vhost.create", owner, VhostCreateArgs{OwnerID: o.ID, PrimaryDomain: "db.panel.example.com", PHPVersion: "8.3"}), api.CodeConflict)

	v := runJob(t, web, "vhost.create", owner, createArgs(o))
	if v.Status != state.JobSucceeded {
		t.Fatalf("create = %+v", v)
	}
	var created struct {
		ID string `json:"vhost_id"`
	}
	if err := json.Unmarshal(v.Result, &created); err != nil {
		t.Fatalf("create result %s: %v", v.Result, err)
	}
	wantJobError(t, runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: created.ID, Aliases: []string{"panel.example.com"}}), api.CodeInvalidArgument)
	wantJobError(t, runJob(t, web, "vhost.update", owner, VhostUpdateArgs{VhostID: created.ID, Aliases: []string{"db.panel.example.com"}}), api.CodeConflict)

	err := checkImport(ctx, e.store, e.host, multiSiteLimits(), transfer.Manifest{VhostID: "v00099", VhostN: 99},
		state.VhostSettings{ID: "v00099", N: 99, Primary: "panel.example.com"})
	if a := api.AsError(err); a == nil || a.Code != api.CodeInvalidArgument {
		t.Errorf("importing a vhost on the panel's hostname = %v", err)
	}
}

func TestPMANeedsAHostnameNoVhostUses(t *testing.T) {
	ctx := context.Background()
	e, web, admin, _ := pmaEnv(t)
	o, err := e.store.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateVhost(ctx, o.ID, "8.3", "db.panel.example.com", nil); err != nil {
		t.Fatal(err)
	}
	wantJobError(t, runJob(t, web, "pma.enable", admin, enableArgs), api.CodeConflict)

	// The panel's hostname is the agent's own, whatever the web process says it is.
	e.host.PanelHost = "panel.example.com"
	wantJobError(t, runJob(t, web, "pma.enable", admin, PMAEnableArgs{Hostname: "panel.example.com", PanelHost: "other.example.com"}), api.CodeInvalidArgument)
}
