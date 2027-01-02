package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestAppRefusals(t *testing.T) {
	if os.Geteuid() == 0 {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{"app", "check", "-dir", "/", "-program", "bin/true"}, &out, &errOut); code != 1 ||
			!strings.Contains(errOut.String(), "refusing to run as root") {
			t.Errorf("as root: code %d, %s", code, errOut.String())
		}
		return
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no command":    {nil, "usage:"},
		"unknown":       {[]string{"stop"}, "usage:"},
		"no port":       {[]string{"run", "--", "/bin/true"}, "port 0"},
		"low port":      {[]string{"run", "-port", "80", "--", "/bin/true"}, "port 80"},
		"no dir":        {[]string{"check", "-program", "x"}, "usage:"},
		"program above": {[]string{"check", "-dir", "/srv", "-program", "../etc/passwd"}, "program"},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), append([]string{"app"}, tc.args...), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%s: code %d, %s", name, code, errOut.String())
		}
	}
}
