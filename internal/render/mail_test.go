package render

import (
	"strings"
	"testing"
)

func TestPHPSendsMailThroughTheGateway(t *testing.T) {
	v, _ := reference(t)
	pool, err := FPM(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"php_admin_value[sendmail_path] = /usr/libexec/paddock/sendmail\n",
		"php_admin_flag[mail.add_x_header] = on\n",
	} {
		if !strings.Contains(string(pool.Data), want) {
			t.Errorf("pool lacks %q", want)
		}
	}

	const bind = "BindReadOnlyPaths=-/run/paddock/mail\n"
	dropIns, err := SandboxDropIns(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dropIns[0].Data), bind) {
		t.Error("Apache, which sends no mail, sees the gateway's socket")
	}
	if !strings.Contains(string(dropIns[1].Data), bind) {
		t.Errorf("PHP-FPM cannot reach the gateway:\n%s", dropIns[1].Data)
	}

	job, err := NewCronJob(3, "every 5m", "artisan", nil)
	if err != nil {
		t.Fatal(err)
	}
	cron, err := CronUnits(v, job)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(cron[0].Data)
	if !strings.Contains(unit, " -d sendmail_path=/usr/libexec/paddock/sendmail -d mail.add_x_header=1 ") || !strings.Contains(unit, bind) {
		t.Errorf("a cron job cannot send mail through the gateway:\n%s", unit)
	}

	props, err := SandboxProperties(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(props, "\n"), "/run/paddock/mail") {
		t.Error("one-off commands see the gateway's socket")
	}
}
