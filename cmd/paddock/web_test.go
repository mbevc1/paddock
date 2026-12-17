package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/mailgw"
	"github.com/mbevc1/paddock/internal/render"
)

// The challenge socket's path appears in several packaged files, and Apache reaches it only
// through a directory that the SELinux module labels httpd_var_run_t.
func TestACMESocketMatchesPackaging(t *testing.T) {
	dir := filepath.Dir(defaultACMESck)
	if dir == "/run/paddock" {
		t.Fatalf("%s sits directly in /run/paddock, whose var_run_t label Apache may not write to", defaultACMESck)
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct{ file, want string }{
		{"deploy/etc/httpd/conf.d/paddock-01-panel.conf", `"unix:` + defaultACMESck + `|`},
		{"deploy/tmpfiles.d/paddock.conf", "d " + dir + " 0755 paddock paddock -\n"},
		{"deploy/systemd/paddock-web.service", "ReadWritePaths=/var/lib/paddock/web " + dir + "\n"},
		// EL 9 looks file labels up under /var/run, the policy's canonical spelling of /run.
		{"deploy/selinux/paddock.cil", `(filecon "/var` + dir + `(/.*)?" any (system_u object_r httpd_var_run_t `},
		{"deploy/selinux/paddock.cil", "(allow httpd_t unconfined_service_t (unix_stream_socket (connectto)))"},
		{"packaging/paddock.spec", "semodule -i %{_datadir}/selinux/packages/paddock.cil"},
		{"packaging/paddock.spec", "restorecon -R " + dir},
	} {
		if !strings.Contains(read(c.file), c.want) {
			t.Errorf("%s lacks %q", c.file, c.want)
		}
	}
}

// phpMyAdmin's PHP-FPM reaches the sign-on socket only through a directory its group may
// enter and the SELinux module labels httpd_var_run_t.
func TestSignonSocketMatchesPackaging(t *testing.T) {
	dir := filepath.Dir(render.PMASignonSocket)
	for _, c := range []struct{ file, want string }{
		{"deploy/tmpfiles.d/paddock.conf", "d " + dir + " 0750 paddock " + render.PMAUser + " -\n"},
		{"deploy/systemd/paddock-web.service", "ReadWritePaths=-" + dir + "\n"},
		{"deploy/selinux/paddock.cil", `(filecon "/var` + dir + `(/.*)?" any (system_u object_r httpd_var_run_t `},
		{"packaging/paddock.spec", "restorecon -R " + dir + " "},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", c.file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), c.want) {
			t.Errorf("%s lacks %q", c.file, c.want)
		}
	}
}

// The mail gateway's paths appear in packaged files and rendered site configs; site PHP, as
// httpd_t, reaches the socket only through a directory the SELinux module labels
// httpd_var_run_t.
func TestMailGatewayMatchesPackaging(t *testing.T) {
	sock := filepath.Dir(mailgw.SocketPath)
	data := filepath.Dir(mailgw.DBPath)
	if mailgw.SendmailPath != "/usr/libexec/paddock/sendmail" || filepath.Dir(mailgw.ConfigPath) != "/etc/paddock" {
		t.Fatalf("paths moved: %s, %s", mailgw.SendmailPath, mailgw.ConfigPath)
	}
	for _, c := range []struct{ file, want string }{
		{"deploy/sysusers.d/paddock.conf", "u " + mailGroup + " - "},
		{"deploy/tmpfiles.d/paddock.conf", "d " + sock + " 0755 paddock-mail paddock-mail -\n"},
		{"deploy/systemd/paddock-mailgw.service", "User=paddock-mail\n"},
		{"deploy/systemd/paddock-mailgw.service", "ExecStart=/usr/bin/paddock mailgw\n"},
		{"deploy/systemd/paddock-mailgw.service", "ReadWritePaths=" + data + " " + sock + "\n"},
		{"deploy/systemd/paddock-agent.service", "Wants=mariadb.service paddock-mailgw.service\n"},
		{"deploy/selinux/paddock.cil", `(filecon "/var` + sock + `(/.*)?" any (system_u object_r httpd_var_run_t `},
		{"packaging/paddock.spec", "restorecon -R " + sock + " "},
		{"packaging/paddock.spec", "ln -s ../../bin/paddock %{buildroot}%{_libexecdir}/paddock/sendmail\n"},
		{"packaging/paddock.spec", "%dir %attr(0700,paddock-mail,paddock-mail) " + data + "\n"},
		{"packaging/paddock.spec", "%systemd_postun_with_restart paddock-agent.service paddock-web.service paddock-mailgw.service\n"},
		{"packaging/bootstrap.sh", "paddock-mailgw.service\n"},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", c.file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), c.want) {
			t.Errorf("%s lacks %q", c.file, c.want)
		}
	}

	v, err := render.NewVhost(12, 3, "8.3", "shop.example.com", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := render.FPM(v)
	if err != nil {
		t.Fatal(err)
	}
	dropIns, err := render.SandboxDropIns(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pool.Data), "sendmail_path] = "+mailgw.SendmailPath+"\n") ||
		!strings.Contains(string(dropIns[1].Data), "BindReadOnlyPaths=-"+sock+"\n") {
		t.Errorf("site PHP cannot reach %s through %s", mailgw.SocketPath, mailgw.SendmailPath)
	}
}
