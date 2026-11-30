package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

func retire(t *testing.T, versions ...string) {
	t.Helper()
	before := validate.RetiredPHPVersions
	validate.RetiredPHPVersions = versions
	t.Cleanup(func() { validate.RetiredPHPVersions = before })
}

func TestRetiredPHPInstall(t *testing.T) {
	e := newEnv(t)
	web := e.client(webUID)
	admin := adminSession(t, e, web)
	retire(t, "8.4")
	v := runJob(t, web, "php.version.install", admin, PHPVersionArgs{Version: "8.4"})
	wantJobError(t, v, api.CodeInvalidArgument)
	if len(e.run.Calls()) != 0 || len(installed(t, e)) != 0 {
		t.Error("a refused install of a retired version touched the host or state")
	}

	retire(t)
	if v := runJob(t, web, "php.version.install", admin, PHPVersionArgs{Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	retire(t, "8.4")
	if v := runJob(t, web, "php.version.install", admin, PHPVersionArgs{Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Errorf("repairing an installed retired version: %+v", v)
	}
	if v := runJob(t, web, "php.version.remove", admin, PHPVersionArgs{Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Errorf("removing a retired version: %+v", v)
	}
}

func TestRetiredPHPForVhosts(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	retire(t, "8.3")

	v := runJob(t, web, "vhost.php.switch", owner, VhostPHPSwitchArgs{VhostID: "v00001", Version: "8.3"})
	wantJobError(t, v, api.CodeInvalidArgument)
	if v.Error != nil && !strings.Contains(v.Error.Message, "PHP 8.3 is retired") {
		t.Errorf("message = %q", v.Error.Message)
	}

	if v := runJob(t, web, "vhost.php.switch", owner, VhostPHPSwitchArgs{VhostID: "v00001", Version: "8.4"}); v.Status != state.JobSucceeded {
		t.Fatalf("switching away from a retired version: %+v", v)
	}
	if sv := vhostState(t, e); sv.PHPVersion != "8.4" {
		t.Errorf("PHP after the switch = %s", sv.PHPVersion)
	}

	o, err := e.store.GetVhost(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	args := createArgs(state.Owner{ID: o.OwnerID})
	args.PrimaryDomain = "blog.example.com"
	args.Aliases = nil
	wantJobError(t, runJob(t, web, "vhost.create", owner, args), api.CodeInvalidArgument)
}
