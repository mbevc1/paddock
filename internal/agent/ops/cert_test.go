package ops

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// testCert returns a chain and key covering the reference vhost's domains.
func testCert(t *testing.T, now time.Time, names ...string) (chain, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

const (
	certFile = "etc/pki/paddock/v00001.crt"
	keyFile  = "etc/pki/paddock/v00001.key"
)

func TestCertUpload(t *testing.T) {
	ctx := context.Background()
	e, web, owner, mark := activeVhost(t)
	chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")

	var status CertStatus
	if err := web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Source != state.CertUpload || status.NotAfter == nil {
		t.Errorf("status = %+v", status)
	}
	for file, mode := range map[string]fs.FileMode{certFile: 0o644, keyFile: 0o600} {
		fi, err := os.Stat(filepath.Join(e.root, file))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v", file, fi, err)
		}
	}
	front := frontConfig(t, e)
	if !strings.Contains(front, "SSLCertificateFile /etc/pki/paddock/v00001.crt") || strings.Contains(front, "MDomain") {
		t.Errorf("front:\n%s", front)
	}
	if got, want := e.run.Commands()[mark:], []string{"/usr/sbin/apachectl configtest", "/usr/bin/systemctl reload httpd.service"}; !slices.Equal(got, want) {
		t.Errorf("commands = %q", got)
	}
	if c, _ := e.store.GetCert(ctx, 1); c.Source != state.CertUpload || len(c.Fingerprint) != 64 {
		t.Errorf("state cert = %+v", c)
	}

	// A suspended vhost keeps answering 503 with its uploaded certificate after resume.
	admin := adminSession(t, e, web)
	if v := runJob(t, web, "vhost.suspend", admin, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "SSLCertificateFile") || !strings.Contains(front, "RedirectMatch 503") {
		t.Errorf("suspended front lost the uploaded certificate:\n%s", front)
	}

	entries, err := e.store.ListAudit(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if strings.Contains(en.Args, "PRIVATE KEY") {
			t.Errorf("audit entry contains the key: %s", en.Op)
		}
	}
}

func TestCertUploadRejects(t *testing.T) {
	ctx := context.Background()
	e, web, owner, mark := activeVhost(t)
	chain, _ := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	_, otherKey := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	partial, partialKey := testCert(t, e.now, "shop.example.com")
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: 999}

	wantCode(t, web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: otherKey}, nil), api.CodeInvalidArgument)
	wantCode(t, web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: partial, KeyPEM: partialKey}, nil), api.CodeInvalidArgument)
	wantCode(t, web.Call(ctx, "cert.upload", stranger, "", CertUploadArgs{VhostID: "v00001", ChainPEM: partial, KeyPEM: partialKey}, nil), api.CodeNotFound)
	if len(e.run.Calls()) != mark {
		t.Error("rejected uploads ran commands")
	}
	for _, f := range []string{certFile, keyFile} {
		if _, err := os.Stat(filepath.Join(e.root, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s written for a rejected upload", f)
		}
	}
}

func TestCertUploadConfigtestFailureRestores(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	before := frontConfig(t, e)
	chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	e.run.On("/usr/sbin/apachectl", "configtest").Fail("AH00526: Syntax error").Times(1)

	wantCode(t, web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, nil), api.CodeApplyFailed)
	if got := frontConfig(t, e); got != before {
		t.Errorf("front not restored:\n%s", got)
	}
	for _, f := range []string{certFile, keyFile} {
		if _, err := os.Stat(filepath.Join(e.root, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left after a failed upload", f)
		}
	}
	if c, _ := e.store.GetCert(ctx, 1); c.Source != state.CertACME {
		t.Errorf("cert source = %s", c.Source)
	}
	if slices.Contains(e.run.Commands(), "/usr/bin/systemctl reload httpd.service") &&
		e.run.Commands()[len(e.run.Commands())-1] == "/usr/bin/systemctl reload httpd.service" {
		t.Error("Apache reloaded with a config that failed configtest")
	}
}

func TestCertStatusFromMDStatus(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	until := time.Date(2027, 1, 30, 10, 0, 0, 0, time.UTC)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "other.example.com"}, {Name: "shop.example.com", State: "ok", NotAfter: until}}, nil
	}
	var st CertStatus
	if err := web.Call(ctx, "cert.status", owner, "", VhostIDArgs{VhostID: "v00001"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Source != state.CertACME || st.State != "ok" || st.NotAfter == nil || !st.NotAfter.Equal(until) {
		t.Errorf("status = %+v", st)
	}

	e.host.MDStatus = func(context.Context) ([]MDDomain, error) { return nil, errors.New("connection refused") }
	if err := web.Call(ctx, "cert.status", owner, "", VhostIDArgs{VhostID: "v00001"}, &st); err != nil || st.Error != "certificate status unavailable" {
		t.Errorf("status without md-status = %+v, %v", st, err)
	}
}

func TestParseMDStatus(t *testing.T) {
	body := `{"version":"2.4.26","managed-domains":[
	  {"name":"shop.example.com","state":2,"state-descr":"certificate(rsa) is valid",
	   "cert":{"rsa":{"valid":{"from":"Tue, 17 Nov 2026 10:00:00 GMT","until":"Mon, 15 Feb 2027 10:00:00 GMT"}},
	           "secp256r1":{"valid":{"until":"Sun, 14 Feb 2027 10:00:00 GMT"}}}},
	  {"name":"new.example.com","state":1,
	   "renewal":{"errors":3,"next-run":"Tue, 01 Dec 2026 10:00:00 GMT","last":{"status":22,"problem":"urn:ietf:params:acme:error:dns"},
	              "log":{"entries":[{"when":"Mon, 30 Nov 2026 10:00:00 GMT","type":"message-errored","detail":"DNS problem: NXDOMAIN"},"junk"]}}},
	  {"name":"staged.example.com","state":1,
	   "renewal":{"finished":true,"last-run":"Thu, 19 Nov 2026 19:34:36 GMT","last":{"status":0}}},
	  {"name":"retrying.example.com","state":1,
	   "renewal":{"errors":2,"last":{"status":0,"activity":"Monitoring challenge status for retrying.example.com"},
	              "log":{"entries":[
	                {"when":"Wed, 16 Dec 2026 10:05:00 GMT","type":"starting"},
	                {"when":"Wed, 16 Dec 2026 10:01:00 GMT","type":"message-error","status":"errored","detail":"notify command failed"},
	                {"when":"Wed, 16 Dec 2026 10:00:00 GMT","type":"renewal-error","status":"urn:ietf:params:acme:error:unauthorized","detail":"domain authorization failed"},
	                {"when":"Wed, 16 Dec 2026 09:00:00 GMT","type":"renewal-error","status":"urn:ietf:params:acme:error:dns","detail":"older failure"}]}}},
	  {"name":"retrying-nolog.example.com","state":1,"renewal":{"errors":1,"last":{"status":0}}},
	  {"name":"progress.example.com","state":1,"renewal":{"errors":0,"last":{"status":0,"detail":"Setting up challenge"}}},
	  {"name":"described.example.com","state":1,"renewal":{"errors":1,"last":{"status":70007,"status-description":"The timeout specified has expired"}}}]}`
	got, err := parseMDStatus([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []MDDomain{
		{Name: "shop.example.com", State: "certificate(rsa) is valid", NotAfter: time.Date(2027, 2, 14, 10, 0, 0, 0, time.UTC)},
		{Name: "new.example.com", State: "1", Error: "urn:ietf:params:acme:error:dns", LastFailed: true, NextRun: "Tue, 01 Dec 2026 10:00:00 GMT", Errors: 3,
			Log: []MDLogEntry{{When: "Mon, 30 Nov 2026 10:00:00 GMT", Type: "message-errored", Detail: "DNS problem: NXDOMAIN"}}},
		{Name: "staged.example.com", State: "1", Staged: true, RenewalRun: "Thu, 19 Nov 2026 19:34:36 GMT"},
		{Name: "retrying.example.com", State: "1", Error: "urn:ietf:params:acme:error:unauthorized", Errors: 2, Log: []MDLogEntry{
			{When: "Wed, 16 Dec 2026 10:05:00 GMT", Type: "starting"},
			{When: "Wed, 16 Dec 2026 10:01:00 GMT", Type: "message-error", Status: "errored", Detail: "notify command failed"},
			{When: "Wed, 16 Dec 2026 10:00:00 GMT", Type: "renewal-error", Status: "urn:ietf:params:acme:error:unauthorized", Detail: "domain authorization failed"},
			{When: "Wed, 16 Dec 2026 09:00:00 GMT", Type: "renewal-error", Status: "urn:ietf:params:acme:error:dns", Detail: "older failure"}}},
		{Name: "retrying-nolog.example.com", State: "1", Error: "1 failed attempt, retrying", Errors: 1},
		{Name: "progress.example.com", State: "1"},
		{Name: "described.example.com", State: "1", Error: "The timeout specified has expired", LastFailed: true, Errors: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseMDStatus:\n got %+v\nwant %+v", got, want)
	}
	if _, err := parseMDStatus([]byte("<html>")); err == nil {
		t.Error("HTML accepted as md-status")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	if domains, err := fetchMDStatus(context.Background(), srv.Client(), srv.URL); err != nil || len(domains) != len(want) {
		t.Errorf("fetchMDStatus = %v, %v", domains, err)
	}
}

func TestMDRenewed(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	root, web := e.client(0), e.client(webUID)
	if err := root.Call(ctx, "front.md-renewed", nil, "", MDRenewedArgs{Domains: []string{"shop.example.com"}}, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := e.run.Commands(), []string{"/usr/sbin/apachectl configtest", "/usr/bin/systemctl reload httpd.service"}; !slices.Equal(got, want) {
		t.Errorf("commands = %q", got)
	}
	wantCode(t, web.Call(ctx, "front.md-renewed", nil, "", MDRenewedArgs{Domains: []string{"shop.example.com"}}, nil), api.CodeForbidden)
	wantCode(t, root.Call(ctx, "front.md-renewed", nil, "", MDRenewedArgs{Domains: []string{"bad domain"}}, nil), api.CodeInvalidArgument)

	e.run.On("/usr/sbin/apachectl").Fail("Syntax error")
	mark := len(e.run.Calls())
	wantCode(t, root.Call(ctx, "front.md-renewed", nil, "", MDRenewedArgs{Domains: []string{"shop.example.com"}}, nil), api.CodeApplyFailed)
	if got := e.run.Commands()[mark:]; !slices.Equal(got, []string{"/usr/sbin/apachectl configtest"}) {
		t.Errorf("reloaded after a failed configtest: %q", got)
	}
}

func uploadedVhost(t *testing.T) (*env, *agent.Client, *api.Actor) {
	t.Helper()
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	if err := web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, nil); err != nil {
		t.Fatal(err)
	}
	return e, web, owner
}

func TestCertBackToACME(t *testing.T) {
	ctx := context.Background()
	e, web, owner := uploadedVhost(t)
	mark := len(e.run.Calls())

	var status CertStatus
	if err := web.Call(ctx, "cert.acme", owner, "", VhostIDArgs{VhostID: "v00001"}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Source != state.CertACME {
		t.Errorf("status = %+v", status)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "MDomain") || strings.Contains(front, "SSLCertificateFile") {
		t.Errorf("front:\n%s", front)
	}
	if got, want := e.run.Commands()[mark:], []string{"/usr/sbin/apachectl configtest", "/usr/bin/systemctl reload httpd.service"}; !slices.Equal(got, want) {
		t.Errorf("commands = %q", got)
	}
	for _, f := range []string{certFile, keyFile} {
		if _, err := os.Stat(filepath.Join(e.root, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left after switching to ACME", f)
		}
	}
	if c, _ := e.store.GetCert(ctx, 1); c.Source != state.CertACME || c.Fingerprint != "" {
		t.Errorf("state cert = %+v", c)
	}

	mark = len(e.run.Calls())
	if err := web.Call(ctx, "cert.acme", owner, "", VhostIDArgs{VhostID: "v00001"}, nil); err != nil || len(e.run.Calls()) != mark {
		t.Errorf("switching a vhost already on ACME ran commands: %v", err)
	}

	other, err := e.store.CreateOwner(ctx, "other", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	stranger := &api.Actor{UserID: 9, Role: api.RoleOwner, OwnerID: other.ID}
	wantCode(t, web.Call(ctx, "cert.acme", stranger, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}

func TestCertBackToACMEConfigtestFailureKeepsUpload(t *testing.T) {
	ctx := context.Background()
	e, web, owner := uploadedVhost(t)
	before := frontConfig(t, e)
	e.run.On("/usr/sbin/apachectl", "configtest").Fail("AH00526: Syntax error").Times(1)

	wantCode(t, web.Call(ctx, "cert.acme", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeApplyFailed)
	if got := frontConfig(t, e); got != before {
		t.Errorf("front not restored:\n%s", got)
	}
	for _, f := range []string{certFile, keyFile} {
		if _, err := os.Stat(filepath.Join(e.root, f)); err != nil {
			t.Errorf("%s removed after a failed switch: %v", f, err)
		}
	}
	if c, _ := e.store.GetCert(ctx, 1); c.Source != state.CertUpload {
		t.Errorf("cert source = %s", c.Source)
	}
}

func TestCertLog(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	logPath := filepath.Join(t.TempDir(), "error_log")
	e.host.FrontErrorLog = logPath
	var log CertLogView
	if err := web.Call(ctx, "cert.log", owner, "", VhostIDArgs{VhostID: "v00001"}, &log); err != nil || len(log.Lines) != 0 {
		t.Fatalf("cert.log without a log = %+v, %v", log, err)
	}
	lines := []string{
		"[Mon Nov 30 10:00:00 2026] [md:error] [pid 1] AH10056: processing shop.example.com: DNS problem: NXDOMAIN",
		"[Mon Nov 30 10:00:01 2026] [md:error] [pid 1] AH10056: processing myshop.example.com: other owner",
		"[Mon Nov 30 10:00:02 2026] [ssl:warn] [pid 1] shop.example.com: not a mod_md line",
		"[Mon Nov 30 10:00:03 2026] [md:notice] [pid 1] www.shop.example.com: the alias",
		"[Mon Nov 30 10:00:04 2026] [md:info] [pid 1] shop.example.com.evil.test: someone else",
		"[Mon Nov 30 10:00:05 2026] [md:info] [pid 1] AH10059: The Managed Domain shop.example.com has been setup and changes will be activated on next (graceful) server restart.",
		"[Mon Nov 30 10:00:06 2026] [md:notice] [pid 1] renewed shop.example.com.",
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := web.Call(ctx, "cert.log", owner, "", VhostIDArgs{VhostID: "v00001"}, &log); err != nil {
		t.Fatal(err)
	}
	if want := []string{lines[0], lines[3], lines[5], lines[6]}; !slices.Equal(log.Lines, want) {
		t.Errorf("cert.log =\n%q\nwant\n%q", log.Lines, want)
	}
	other := &api.Actor{UserID: 99, Role: api.RoleOwner, OwnerID: owner.OwnerID + 1}
	wantCode(t, web.Call(ctx, "cert.log", other, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeNotFound)
}

func TestCertStatusCarriesTheRenewal(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	e.host.MDStatus = func(context.Context) ([]MDDomain, error) {
		return []MDDomain{{Name: "shop.example.com", State: "renewing", Error: "DNS problem", RenewalRun: "Mon, 30 Nov 2026 10:00:00 GMT",
			NextRun: "Tue, 01 Dec 2026 10:00:00 GMT", Errors: 2, Log: []MDLogEntry{{When: "w", Type: "message-errored", Detail: "d"}}}}, nil
	}
	var st CertStatus
	if err := web.Call(ctx, "cert.status", owner, "", VhostIDArgs{VhostID: "v00001"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Error != "DNS problem" || st.LastRun != "Mon, 30 Nov 2026 10:00:00 GMT" || st.NextRun != "Tue, 01 Dec 2026 10:00:00 GMT" ||
		st.Errors != 2 || len(st.Log) != 1 || st.Log[0].Detail != "d" {
		t.Errorf("cert.status = %+v", st)
	}
}

func TestSuspendedVhostKeepsItsCertificateUnrenewed(t *testing.T) {
	ctx := context.Background()
	e, web, owner, _ := activeVhost(t)
	admin := adminSession(t, e, web)
	if v := runJob(t, web, "vhost.suspend", admin, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	if front := frontConfig(t, e); !strings.Contains(front, "<MDomain shop.example.com www.shop.example.com>\n    MDRequireHttps permanent\n    MDRenewMode manual\n</MDomain>") {
		t.Errorf("suspended front still renews its certificate:\n%s", front)
	}
	chain, key := testCert(t, e.now, "shop.example.com", "www.shop.example.com")
	wantCode(t, web.Call(ctx, "cert.upload", owner, "", CertUploadArgs{VhostID: "v00001", ChainPEM: chain, KeyPEM: key}, nil), api.CodeConflict)
	wantCode(t, web.Call(ctx, "cert.acme", owner, "", VhostIDArgs{VhostID: "v00001"}, nil), api.CodeConflict)

	if v := runJob(t, web, "vhost.resume", admin, VhostIDArgs{VhostID: "v00001"}); v.Status != state.JobSucceeded {
		t.Fatal(v)
	}
	if front := frontConfig(t, e); strings.Contains(front, "MDRenewMode") || !strings.Contains(front, "<MDomain shop.example.com www.shop.example.com>\n") {
		t.Errorf("resumed front does not renew its certificate:\n%s", front)
	}
}
