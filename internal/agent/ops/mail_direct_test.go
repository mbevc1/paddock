package ops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/system"
)

// nftListing is what nft 1.0.9 prints for the counter set holding elems.
func nftListing(elems ...string) string {
	elem := ""
	if len(elems) > 0 {
		elem = `"elem": [` + strings.Join(elems, ", ") + `], `
	}
	return `{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, ` +
		`{"set": {"family": "inet", "name": "mail_out", "table": "paddock", "type": ["uid", "inet_service"], "handle": 2, ` +
		`"size": 65535, "flags": ["dynamic"], ` + elem + `"stmt": [{"counter": null}]}}]}`
}

func nftCounter(uid, port, n int) string {
	return fmt.Sprintf(`{"elem": {"val": {"concat": [%d, %d]}, "counter": {"packets": %d, "bytes": %d}}}`, uid, port, n, 52*n)
}

func TestReadMailDirect(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	list := e.run.On("/usr/sbin/nft", "-j")
	list.Return(system.Result{Stdout: []byte(nftListing(nftCounter(1000000001, 587, 2), nftCounter(1000000007, 587, 1), nftCounter(1000000001, 465, 1)))}, nil).Times(1)
	mark := len(e.run.Calls())
	if err := ReadMailDirect(ctx, e.store, e.host); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(e.run.Calls()[mark].Argv, " "); got != "/usr/sbin/nft -j list set inet paddock mail_out" {
		t.Errorf("read with %s", got)
	}
	counts := func(want ...MailDirectPort) {
		t.Helper()
		var v MailDirectView
		if err := web.Call(ctx, "vhost.mail.direct", owner, "", VhostIDArgs{VhostID: "v00001"}, &v); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(v.Ports, want) || v.Days != 30 {
			t.Errorf("v00001's connections = %+v, want %+v", v, want)
		}
	}
	counts(MailDirectPort{465, 1, 1}, MailDirectPort{587, 2, 2})

	// The next day, after the rules were loaded again.
	e.now = e.now.Add(24 * time.Hour)
	for _, out := range []string{nftListing(), nftListing(nftCounter(1000000001, 587, 3))} {
		e.run.On("/usr/sbin/nft", "-j").Return(system.Result{Stdout: []byte(out)}, nil).Times(1)
		if err := ReadMailDirect(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	counts(MailDirectPort{465, 0, 1}, MailDirectPort{587, 3, 5})

	for _, out := range []string{"", `{"nftables": []}`, nftListing(`{"elem": {"val": 5}}`)} {
		e.run.On("/usr/sbin/nft", "-j").Return(system.Result{Stdout: []byte(out)}, nil).Times(1)
		if err := ReadMailDirect(ctx, e.store, e.host); err == nil {
			t.Errorf("a listing of %q raised no error", out)
		}
	}
	e.run.On("/usr/sbin/nft", "-j").Fail("Error: No such file or directory").Times(1)
	if err := ReadMailDirect(ctx, e.store, e.host); err == nil {
		t.Error("a missing set raised no error")
	}
	counts(MailDirectPort{465, 0, 1}, MailDirectPort{587, 3, 5})

	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: 999}
	wantCode(t, web.Call(ctx, "vhost.mail.direct", other, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}
