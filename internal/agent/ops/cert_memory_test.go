package ops

import (
	"context"
	"testing"
	"time"
)

// mod_md forgets a failing domain's renewal job whenever the front Apache restarts, so the
// failure must survive md-status going quiet until a renewed certificate shows up.
func TestCertFailureSurvivesModMDForgettingIt(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	var md MDDomain
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return []MDDomain{md}, nil }
	status := func() CertStatus {
		t.Helper()
		var st CertStatus
		if err := web.Call(ctx, "cert.status", owner, "", VhostIDArgs{VhostID: "v00001"}, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	old := e.now.Add(20 * 24 * time.Hour)
	steps := []struct {
		name string
		md   MDDomain
		want string
	}{
		{"failed", MDDomain{Name: "shop.example.com", NotAfter: old, Errors: 3, Error: "urn:ietf:params:acme:error:unauthorized", LastFailed: true}, "urn:ietf:params:acme:error:unauthorized"},
		{"purged on restart", MDDomain{Name: "shop.example.com", NotAfter: old}, "urn:ietf:params:acme:error:unauthorized"},
		{"retrying", MDDomain{Name: "shop.example.com", NotAfter: old, Errors: 1, Error: "1 failed attempt, retrying"}, "urn:ietf:params:acme:error:unauthorized"},
		{"failed again", MDDomain{Name: "shop.example.com", NotAfter: old, Errors: 1, Error: "urn:ietf:params:acme:error:dns", LastFailed: true}, "urn:ietf:params:acme:error:dns"},
		{"purged again", MDDomain{Name: "shop.example.com", NotAfter: old}, "urn:ietf:params:acme:error:dns"},
		{"renewed", MDDomain{Name: "shop.example.com", NotAfter: old.Add(90 * 24 * time.Hour)}, ""},
		{"still renewed", MDDomain{Name: "shop.example.com", NotAfter: old.Add(90 * 24 * time.Hour)}, ""},
	}
	for _, s := range steps {
		md = s.md
		if got := status().Error; got != s.want {
			t.Errorf("%s: error = %q, want %q", s.name, got, s.want)
		}
	}

	md = MDDomain{Name: "shop.example.com", Errors: 2, Error: "boom", LastFailed: true}
	if got := status().Error; got != "boom" {
		t.Fatalf("error = %q", got)
	}
	md = MDDomain{Name: "shop.example.com", Staged: true}
	if got := status().Error; got != "" {
		t.Errorf("a staged renewal kept the failure: %q", got)
	}

	md = MDDomain{Name: "shop.example.com", Errors: 1, Error: "no certificate yet", LastFailed: true}
	status()
	md = MDDomain{Name: "shop.example.com", NotAfter: old, Errors: 2, Error: "no certificate yet", LastFailed: true}
	status()
	md = MDDomain{Name: "shop.example.com", NotAfter: old}
	if got := status().Error; got != "no certificate yet" {
		t.Errorf("a certificate that predates the failure cleared it: %q", got)
	}
	md = MDDomain{Name: "shop.example.com", Staged: true}
	status()

	md = MDDomain{Name: "shop.example.com", Errors: 2, Error: "2 failed attempts, retrying"}
	status()
	md = MDDomain{Name: "shop.example.com"}
	if got := status().Error; got != "2 failed attempts, retrying" {
		t.Errorf("a failure first seen while mod_md retried was not kept: %q", got)
	}

	md = MDDomain{Name: "shop.example.com", Errors: 2, Error: "boom", LastFailed: true}
	status()
	md = MDDomain{Name: "other.example.com"}
	status()
	if got, err := e.store.CertFailures(ctx); err != nil || len(got) != 0 {
		t.Errorf("a domain mod_md no longer manages kept its failure: %v, %v", got, err)
	}
}

func TestCertFailureEventAfterModMDForgetsIt(t *testing.T) {
	ctx := context.Background()
	e, _, _, _ := activeVhost(t)
	md := MDDomain{Name: "shop.example.com", Errors: 2, Error: "urn:ietf:params:acme:error:dns", LastFailed: true}
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return []MDDomain{md}, nil }
	scan := func() {
		t.Helper()
		scriptUsage(e, 1, 0)
		if err := ScanUsage(ctx, e.store, e.host); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	md = MDDomain{Name: "shop.example.com"}
	e.now = e.now.Add(25 * time.Hour)
	scan()
	if kinds := eventKinds(t, e); len(kinds) != 2 {
		t.Errorf("events = %q; want the failure reported again the next day", kinds)
	}
}
