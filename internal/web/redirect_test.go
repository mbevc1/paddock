package web

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

func redirectHarness(t *testing.T) (*harness, *browser) {
	t.Helper()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	return h, b
}

func TestCreateVhostOfEitherKind(t *testing.T) {
	h, b := redirectHarness(t)
	var got ops.VhostCreateArgs
	h.agent.on("vhost.create", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		got = ops.VhostCreateArgs{}
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, json.Unmarshal(args, &got)
	})
	form := url.Values{"primary": {"old.example.com"}, "aliases": {"www.old.example.com"}, "php": {"8.3"}, "database": {"app"},
		"url": {"https://new.example.com/blog"}, "code": {"302"}, "keep_path": {"on"}}

	form.Set("kind", "redirect")
	wantRedirect(t, b.do("POST", "/vhosts", form), "/jobs/")
	want := ops.RedirectArgs{URL: "https://new.example.com/blog", Code: 302, KeepPath: true}
	if got.Redirect == nil || *got.Redirect != want || got.PHPVersion != "" || got.Database != "" || got.PrimaryDomain != "old.example.com" || got.AllowHTTP {
		t.Errorf("redirect create = %+v, redirect %+v", got, got.Redirect)
	}

	form.Set("kind", "site")
	form.Set("https_redirect", "on")
	wantRedirect(t, b.do("POST", "/vhosts", form), "/jobs/")
	if got.Redirect != nil || got.PHPVersion != "8.3" || got.Database != "app" || got.AllowHTTP {
		t.Errorf("site create = %+v", got)
	}
	form.Del("https_redirect")
	wantRedirect(t, b.do("POST", "/vhosts", form), "/jobs/")
	if !got.AllowHTTP {
		t.Error("a site created without the HTTPS redirect redirects")
	}
}

func TestNewVhostFormOffersRedirect(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerView{ID: 3}, nil })
	body := b.do("GET", "/vhosts/new", nil).Body.String()
	for _, want := range []string{
		`<input type="radio" name="kind" value="site" checked>`, `<input type="radio" name="kind" value="redirect">`,
		`<div class="stack redirect-only">`, `<input name="url" type="url" value=""`,
		`<option value="302" selected>`, `<input type="checkbox" name="keep_path" checked>`,
		`<input type="checkbox" name="https_redirect" checked> HTTPS redirect`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("new vhost form lacks %q", want)
		}
	}
	site, _, _ := strings.Cut(body, `<div class="stack redirect-only">`)
	if !strings.Contains(site, `name="https_redirect"`) {
		t.Error("the HTTPS redirect checkbox is not among the site's fields")
	}
}

func redirectDetail() ops.VhostDetail {
	return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00001", OwnerID: 3, Status: "active", Primary: "old.example.com",
		Aliases: []string{}, Redirect: &ops.RedirectView{URL: "https://new.example.com/sale?a=1&b=2", Code: 302}}}
}

func TestRedirectVhostPage(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return redirectDetail(), nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("cert.status", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.CertStatus{Source: "acme"}, nil })
	body := b.do("GET", "/vhosts/v00001", nil).Body.String()
	for _, want := range []string{
		`<code>v00001</code> · Redirect 302 · `, `<h2>Redirect</h2>`,
		`<a href="https://new.example.com/sale?a=1&amp;b=2" rel="noopener noreferrer">https://new.example.com/sale?a=1&amp;b=2</a> with status 302, whatever path they asked for.`,
		`<form method="post" action="/vhosts/v00001/redirect" class="stack">`, `<option value="302" selected>`,
		`<input type="checkbox" name="keep_path">`, `<h2>Domains</h2>`, `<h2>Certificate</h2>`, `<h2>Delete vhost</h2>`,
		`It answers 503 instead of redirecting until you enable it again.`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("redirect page lacks %q", want)
		}
	}
	for _, unwanted := range []string{`<h2>PHP</h2>`, `<h2>Files</h2>`, `<h2>Cron jobs</h2>`, `Databases`, `<h2>Backups</h2>`, `<h2>SFTP access</h2>`, `/logs"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("redirect page shows %q", unwanted)
		}
	}
	for _, c := range h.agent.calls {
		if slices.Contains([]string{"files.archives.list", "cron.list", "backup.vhost", "db.server.version"}, c.Op) {
			t.Errorf("the redirect page asked the agent for %s", c.Op)
		}
	}
}

func TestSetRedirect(t *testing.T) {
	h, b := redirectHarness(t)
	var got ops.VhostRedirectArgs
	h.agent.on("vhost.redirect.set", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		return nil, json.Unmarshal(args, &got)
	})
	form := url.Values{"url": {" https://new.example.com/ "}, "code": {"301"}, "keep_path": {"on"}}
	wantRedirect(t, b.do("POST", "/vhosts/v00001/redirect", form), "/vhosts/v00001?flash=Redirect+saved.")
	want := ops.VhostRedirectArgs{VhostID: "v00001", RedirectArgs: ops.RedirectArgs{URL: "https://new.example.com/", Code: 301, KeepPath: true}}
	if got != want {
		t.Errorf("args = %+v, want %+v", got, want)
	}

	h.agent.on("vhost.redirect.set", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInvalidArgument, "redirect code must be 301 or 302")
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00001/redirect", url.Values{"code": {"307"}}), "/vhosts/v00001?error=redirect+code+must+be+301+or+302")
}

func TestVhostListShowsRedirects(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{redirectDetail().VhostView, {ID: "v00002", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com"}}, nil
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	for _, want := range []string{`<td class="wide-only"><span class="muted">redirect 302</span></td>`, `<td class="wide-only">8.3</td>`} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost list lacks %q", want)
		}
	}
}

func storageDetail(on bool) ops.VhostDetail {
	d := redirectDetail()
	d.Storage = on
	if on {
		d.Access = &ops.AccessView{Account: "v00001", Keys: []ops.KeyView{{Fingerprint: "SHA256:abc", PublicKey: "ssh-ed25519 AAAA laptop"}}}
	}
	return d
}

func TestRedirectPrivateSpaceOff(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return storageDetail(false), nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	body := b.do("GET", "/vhosts/v00001", nil).Body.String()
	for _, want := range []string{`<h2>Private space</h2>`, `<p>Off. Turn it on`, `<form method="post" action="/vhosts/v00001/storage/on" class="inline">`} {
		if !strings.Contains(body, want) {
			t.Errorf("redirect page lacks %q", want)
		}
	}
	for _, unwanted := range []string{`<h2>Files</h2>`, `<h2>Backups</h2>`, `<h2>SFTP access</h2>`, `/storage/off`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("redirect page shows %q", unwanted)
		}
	}
}

func TestRedirectPrivateSpaceOn(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return storageDetail(true), nil })
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("files.archives.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DumpFile{{Name: "backup-20261117-120000.tar.gz", Size: 4}}, nil
	})
	h.agent.on("backup.vhost", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostBackupsView{Plans: []ops.BackupCoverView{}, Backups: []ops.VhostBackupView{{Name: "20261117-120000", Files: true}}}, nil
	})
	body := b.do("GET", "/vhosts/v00001", nil).Body.String()
	for _, want := range []string{
		`<h2>Private space</h2>`, `<p>On: <code>old.example.com/private/</code> keeps files with this redirect`,
		`<form method="post" action="/vhosts/v00001/storage/off" class="inline" data-confirm="Turn off the private space of old.example.com? Its files, SFTP account and keys are removed. Only its backups, if any, keep a copy.">`,
		`<h2>Files</h2>`, `Backups copied for download land in <code>old.example.com/transfer/</code>`, `<code>backup-20261117-120000.tar.gz</code>`,
		`<h2>Backups</h2>`, `href="/vhosts/v00001/backups/20261117-120000">Restore</a>`,
		`<h2>SFTP access</h2>`, `The private space is the <code>old.example.com/</code> folder; keep files in <code>old.example.com/private/</code>.`,
		`scp -r ./* v00001@`, `:old.example.com/private/</code>`, `<code>SHA256:abc</code>`, `the private space's files stay.`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("redirect page lacks %q", want)
		}
	}
	for _, unwanted := range []string{`<h2>PHP</h2>`, `<h2>Cron jobs</h2>`, `Databases`, `/files/extract`, `/files/export`, `/logs"`, `:old.example.com/public/`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("redirect page shows %q", unwanted)
		}
	}
	var asked []string
	for _, c := range h.agent.calls {
		asked = append(asked, c.Op)
	}
	for _, op := range []string{"files.archives.list", "backup.vhost", "host.ssh.keys"} {
		if !slices.Contains(asked, op) {
			t.Errorf("the page did not ask for %s: %v", op, asked)
		}
	}
	for _, op := range []string{"cron.list", "db.server.version", "db.info"} {
		if slices.Contains(asked, op) {
			t.Errorf("the page asked for %s", op)
		}
	}
}

func TestSetRedirectStorage(t *testing.T) {
	h, b := redirectHarness(t)
	var got []string
	h.agent.on("vhost.storage.set", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		got = append(got, string(args))
		return api.JobResult{JobID: "j9"}, nil
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00001/storage/on", url.Values{}), "/jobs/j9?next=%2Fvhosts%2Fv00001")
	wantRedirect(t, b.do("POST", "/vhosts/v00001/storage/off", url.Values{}), "/jobs/j9?next=%2Fvhosts%2Fv00001")
	if want := []string{`{"vhost_id":"v00001","on":true}`, `{"vhost_id":"v00001","on":false}`}; !slices.Equal(got, want) {
		t.Errorf("vhost.storage.set args = %q", got)
	}
}

func TestVhostListShowsRedirectFiles(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{storageDetail(true).VhostView}, nil
	})
	if body := b.do("GET", "/vhosts", nil).Body.String(); !strings.Contains(body, `<td class="wide-only"><span class="muted">redirect 302 + files</span></td>`) {
		t.Errorf("vhost list:\n%s", body)
	}
}

func TestRedirectRestorePageOffersPrivateOnly(t *testing.T) {
	h, b := redirectHarness(t)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return storageDetail(true), nil })
	h.agent.on("backup.vhost", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostBackupsView{Backups: []ops.VhostBackupView{{Name: "20261117-120000", Files: true}}}, nil
	})
	body := b.do("GET", "/vhosts/v00001/backups/20261117-120000", nil).Body.String()
	if !strings.Contains(body, `<select name="files"><option value="private">private/</option></select>`) ||
		strings.Contains(body, `value="public"`) || strings.Contains(body, `<h2>Databases</h2>`) || strings.Contains(body, "database dumps") {
		t.Errorf("restore page:\n%s", body)
	}
}
