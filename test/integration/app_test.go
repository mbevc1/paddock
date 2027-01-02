//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// appPort is in the base SELinux policy under another type, so the agent must relabel it.
const appPort = 8000

// appScript serves, on every address, a report of what the program was given and what it can do.
const appScript = `
import errno, http.server, json, os, socket

def attempt(f):
    try:
        f()
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))

def bind(port):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
    finally:
        s.close()

def connect(family, addr):
    s = socket.socket(family)
    s.settimeout(3)
    try:
        s.connect(addr)
    finally:
        s.close()

def write(path):
    with open(path, "w") as f:
        f.write("x")

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "host": self.headers["Host"], "uid": os.getuid(), "cwd": os.getcwd(), "secret": os.environ.get("SECRET"),
            "context": open("/proc/self/attr/current").read().strip("\0\n"),
            "own folder": attempt(lambda: write("data.txt")),
            "etc": attempt(lambda: write("/etc/paddock-itest")),
            "libraries": attempt(lambda: write("/usr/lib64/paddock-itest.so")),
            "env file": attempt(lambda: open("/etc/paddock/apps/" + os.path.basename(os.path.dirname(os.getcwd())) + ".env")),
            "other port": attempt(lambda: bind(8001)),
            "any port": attempt(lambda: bind(0)),
            "agent": attempt(lambda: connect(socket.AF_UNIX, "/run/paddock/agent.sock")),
            "sites": os.listdir("/srv/www"),
        }).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

print("itest app is up", flush=True)
http.server.ThreadingHTTPServer(("", int(os.environ["PORT"])), Handler).serve_forever()
`

// selfSigned returns a certificate for domain and its key in PEM.
func selfSigned(t *testing.T, domain string) (cert, key string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestAppVhost(t *testing.T) {
	h := newAgent(t)
	const secret = `a "b" \c $d 'e' %h ` + "`f`"
	domain := "itest-" + randomHex(t, 4) + ".test"
	app := ops.AppArgs{Program: "bin/server", Args: []string{"app.py"}, Port: appPort, Env: map[string]*string{"SECRET": ptrTo(secret)}}
	job := h.mustJob(t, "vhost.create", ops.VhostCreateArgs{OwnerID: h.newOwner(t, ops.LimitsArgs{}), PrimaryDomain: domain, App: &app}, 5*time.Minute)
	var created ops.VhostResult
	if err := json.Unmarshal(job.Result, &created); err != nil {
		t.Fatal(err)
	}
	id := created.VhostID
	deleted := false
	remove := func() {
		if !deleted {
			deleted = true
			h.mustJob(t, "vhost.delete", ops.VhostDeleteArgs{VhostID: id, Confirm: domain}, 5*time.Minute)
		}
	}
	t.Cleanup(remove)
	restart := func() api.Code {
		t.Helper()
		v := h.job(t, "vhost.app.restart", ops.VhostIDArgs{VhostID: id}, 2*time.Minute)
		if v.Status == state.JobSucceeded {
			return ""
		}
		t.Logf("restart: %s", v.Error.Message)
		return v.Error.Code
	}

	if code := restart(); code != api.CodeConflict {
		t.Errorf("starting a program that is not uploaded: %q", code)
	}
	mkdirAs(t, id, "private/bin")
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(python) // #nosec G304 -- the system's own Python.
	if err != nil {
		t.Fatal(err)
	}
	// An SFTP upload is not executable; the agent makes it so.
	writeAs(t, id, "private/bin/server", string(binary), 0o640)
	writeAs(t, id, "private/app.py", appScript, 0o640)
	if code := restart(); code != "" {
		t.Fatalf("restart: %s", code)
	}

	set := func(change func(*ops.AppArgs)) {
		t.Helper()
		app.Env = map[string]*string{"SECRET": nil}
		change(&app)
		h.mustJob(t, "vhost.app.set", ops.VhostAppArgs{VhostID: id, AppArgs: app}, 2*time.Minute)
	}
	set(func(a *ops.AppArgs) { a.Networks = []string{"203.0.113.5"} })

	// A visitor the access list refuses must not stop Let's Encrypt, which checks over plain HTTP.
	h.mustCall(t, "vhost.https_redirect.set", ops.VhostHTTPSRedirectArgs{VhostID: id}, nil)
	plain := func(path string) string {
		return output(t, "", "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: "+domain, "http://127.0.0.1"+path)
	}
	if code := plain("/"); code != "403" {
		t.Errorf("a visitor outside the allowed networks over plain HTTP: %s", code)
	}
	if code := plain("/.well-known/acme-challenge/none"); code == "403" {
		t.Error("the access list blocks Let's Encrypt's checks")
	}
	set(func(a *ops.AppArgs) { a.Networks = nil })
	if code := plain("/"); code != "200" {
		t.Errorf("plain HTTP without an access list: %s", code)
	}
	chain, key := selfSigned(t, domain)
	h.mustCall(t, "cert.upload", ops.CertUploadArgs{VhostID: id, ChainPEM: chain, KeyPEM: key}, nil)

	code, body := frontGet(t, domain)
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK {
		t.Fatalf("front: %d %s (%v)", code, body, err)
	}
	t.Logf("the program reports: %s", body)
	for name, want := range map[string]any{
		"host": domain, "uid": float64(atoi(t, uidOf(t, id))), "cwd": "/srv/www/" + id + "/private", "secret": secret,
		"context": "system_u:system_r:paddock_app_t:s0", "own folder": "ok", "etc": "EROFS", "libraries": "EROFS",
		"env file": "EACCES", "other port": "EACCES", "any port": "EACCES", "agent": "ENOENT",
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
	if sites, _ := got["sites"].([]any); len(sites) != 1 || sites[0] != id {
		t.Errorf("the program sees the folders %v", got["sites"])
	}

	url := "http://127.0.0.1:8000/"
	if out := asApache(t, "/usr/bin/curl", "-sS", "-m", "10", url); !strings.Contains(out, `"uid"`) {
		t.Errorf("Apache on the app's port: %s", out)
	}
	for _, out := range []string{output(t, "", "/usr/bin/curl", "-sS", "-m", "10", url), asVhostUID(t, id, "/usr/bin/curl", "-sS", "-m", "10", url)} {
		if !strings.Contains(strings.ToLower(out), "refused") {
			t.Errorf("a user other than Apache reached the app's port: %s", out)
		}
	}
	if out := mustRun(t, "/usr/sbin/semanage", "port", "-l", "-C", "-n"); !strings.Contains(out, "paddock_app_port_t") {
		t.Errorf("port labels: %s", out)
	}
	var log ops.AppLog
	h.mustCall(t, "vhost.app.log", ops.VhostAppLogArgs{VhostID: id}, &log)
	if !strings.Contains(strings.Join(log.Lines, "\n"), "itest app is up") {
		t.Errorf("log = %q", log.Lines)
	}

	pid := mainPID(t, "paddock-app-"+id+".service")
	set(func(a *ops.AppArgs) { a.Networks = []string{"203.0.113.5"} })
	if code, _ := frontGet(t, domain); code != http.StatusForbidden {
		t.Errorf("a visitor outside the allowed networks: %d", code)
	}
	set(func(a *ops.AppArgs) { a.Networks = []string{"127.0.0.0/8"} })
	if code, _ := frontGet(t, domain); code != http.StatusOK {
		t.Errorf("a visitor in an allowed network: %d", code)
	}
	if now := mainPID(t, "paddock-app-"+id+".service"); now != pid {
		t.Error("changing the access list restarted the program")
	}

	h.mustJob(t, "vhost.suspend", ops.VhostIDArgs{VhostID: id}, 2*time.Minute)
	if code, _ := frontGet(t, domain); code != http.StatusServiceUnavailable {
		t.Errorf("suspended: %d", code)
	}
	h.mustJob(t, "vhost.resume", ops.VhostIDArgs{VhostID: id}, 2*time.Minute)

	// The front must send visitors back to the program as soon as it is up after a crash.
	mustRun(t, "/usr/bin/systemctl", "kill", "--signal=KILL", "paddock-app-"+id+".service")
	deadline := time.Now().Add(time.Minute)
	for code = 0; code != http.StatusOK && time.Now().Before(deadline); time.Sleep(time.Second) {
		code, _ = frontGet(t, domain)
	}
	if code != http.StatusOK {
		t.Errorf("after a crash: %d", code)
	}

	remove()
	if out := mustRun(t, "/usr/sbin/semanage", "port", "-l", "-C", "-n"); strings.Contains(out, "paddock_app_port_t") {
		t.Errorf("port labels after delete: %s", out)
	}
	if out := mustRun(t, "/usr/sbin/nft", "list", "table", "inet", "paddock"); strings.Contains(out, "8000") {
		t.Errorf("firewall after delete:\n%s", out)
	}
}
