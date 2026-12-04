package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no arguments", args: nil, wantCode: 2, wantStderr: "Usage: paddock"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "Usage: paddock"},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "paddock dev\n"},
		{name: "-v", args: []string{"-v"}, wantCode: 0, wantStdout: "paddock dev\n"},
		{name: "-version", args: []string{"-version"}, wantCode: 0, wantStdout: "paddock dev\n"},
		{name: "--version", args: []string{"--version"}, wantCode: 0, wantStdout: "paddock dev\n"},
		{name: "unknown command", args: []string{"bogus"}, wantCode: 2, wantStderr: `unknown command "bogus"`},
		{name: "stub", args: []string{"teardown"}, wantCode: 1, wantStderr: "paddock teardown: not implemented yet"},
		{name: "setup with arguments", args: []string{"setup", "extra"}, wantCode: 1, wantStderr: "unexpected arguments"},
		{name: "web without hostname", args: []string{"web"}, wantCode: 1, wantStderr: "-hostname"},
		{name: "admin without subcommand", args: []string{"admin"}, wantCode: 1, wantStderr: "usage: paddock admin"},
		{name: "admin add without username", args: []string{"admin", "add"}, wantCode: 1, wantStderr: "usage: paddock admin"},
		{name: "admin unknown subcommand", args: []string{"admin", "rename", "alice"}, wantCode: 1, wantStderr: "usage: paddock admin"},
		{name: "admin bad username", args: []string{"admin", "add", "Bad Name"}, wantCode: 1, wantStderr: "username"},
		{name: "agent-notify without event", args: []string{"agent-notify"}, wantCode: 1, wantStderr: "usage: paddock agent-notify"},
		{name: "agent-notify without domains", args: []string{"agent-notify", "md-renewed"}, wantCode: 1, wantStderr: "usage: paddock agent-notify"},
		{name: "reconcile without -all", args: []string{"reconcile"}, wantCode: 1, wantStderr: "usage: paddock reconcile"},
		{name: "backup without subcommand", args: []string{"backup"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup unknown subcommand", args: []string{"backup", "restore"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup run without vhost", args: []string{"backup", "run"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup run bad vhost", args: []string{"backup", "run", "../x"}, wantCode: 1, wantStderr: "vhost"},
		{name: "db without subcommand", args: []string{"db"}, wantCode: 1, wantStderr: "usage: paddock db"},
		{name: "db unknown subcommand", args: []string{"db", "drop"}, wantCode: 1, wantStderr: "usage: paddock db"},
		{name: "db restart without yes", args: []string{"db", "restart"}, wantCode: 1, wantStdout: "-yes to go ahead", wantStderr: "not restarted"},
		{name: "db set without value", args: []string{"db", "set", "max_connections"}, wantCode: 1, wantStderr: "usage: paddock db"},
		{name: "db set unknown", args: []string{"db", "set", "bind_address", "0.0.0.0"}, wantCode: 1, wantStderr: "not a setting Paddock manages"},
		{name: "db set bad size", args: []string{"db", "set", "max_allowed_packet", "1.5G"}, wantCode: 1, wantStderr: "whole number"},
		{name: "db upgrade extra", args: []string{"db", "upgrade", "now"}, wantCode: 1, wantStderr: "usage: paddock db"},
		{name: "backup restore without what", args: []string{"backup", "restore", "v00001", "20261204-030000"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup restore both", args: []string{"backup", "restore", "v00001", "20261204-030000", "-files", "all", "-db", "v00001_app"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup restore bad vhost", args: []string{"backup", "restore", "../x", "20261204-030000", "-files", "all"}, wantCode: 1, wantStderr: "vhost"},
		{name: "backup list bad vhost", args: []string{"backup", "list", "../x"}, wantCode: 1, wantStderr: "vhost"},
		{name: "backup list two", args: []string{"backup", "list", "v00001", "v00002"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup run bad plan", args: []string{"backup", "run", "-plan", "a b"}, wantCode: 1, wantStderr: "plan name"},
		{name: "backup location bad path", args: []string{"backup", "location", "/etc/x"}, wantCode: 1, wantStderr: "lies in /etc"},
		{name: "backup run vhost and plan", args: []string{"backup", "run", "-plan", "nightly", "v00001"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup plans with arguments", args: []string{"backup", "plans", "x"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup plan list with arguments", args: []string{"backup", "plan", "list", "x"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup plan ls with arguments", args: []string{"backup", "plan", "ls", "x"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup location floor too high", args: []string{"backup", "location", "-floor", "91"}, wantCode: 1, wantStderr: "-floor is 0 to 90"},
		{name: "backup location floor negative", args: []string{"backup", "location", "-floor", "-1"}, wantCode: 1, wantStderr: "-floor is 0 to 90"},
		{name: "flags after the path", args: []string{"backup", "location", "/etc/x", "-floor", "10"}, wantCode: 1, wantStderr: "lies in /etc"},
		{name: "a bad floor after the path", args: []string{"backup", "location", "/mnt/b", "-floor", "91"}, wantCode: 1, wantStderr: "-floor is 0 to 90"},
		{name: "help for a command", args: []string{"help", "reconcile"}, wantCode: 0, wantStderr: "Usage: paddock reconcile -all"},
		{name: "-h of a command", args: []string{"setup", "-h"}, wantCode: 0, wantStderr: "Usage: paddock setup [-admin NAME]"},
		{name: "help for a group", args: []string{"help", "backup"}, wantCode: 0, wantStdout: "Usage: paddock backup location"},
		{name: "-h of a group", args: []string{"admin", "-h"}, wantCode: 0, wantStdout: "Usage: paddock admin add"},
		{name: "-h of a subcommand", args: []string{"backup", "location", "-h"}, wantCode: 0, wantStderr: "-floor int"},
		{name: "-h of plan add", args: []string{"backup", "plan", "add", "-h"}, wantCode: 0, wantStderr: "Usage: paddock backup plan add NAME [flags]"},
		{name: "-h after a plan name", args: []string{"backup", "plan", "edit", "nightly", "-h"}, wantCode: 0, wantStderr: "-schedule string"},
		{name: "-h of plan", args: []string{"backup", "plan", "-h"}, wantCode: 0, wantStdout: "paddock backup plan list"},
		{name: "-h of transfer", args: []string{"transfer", "-h"}, wantCode: 0, wantStdout: "Usage: paddock transfer"},
		{name: "-h of agent-notify", args: []string{"agent-notify", "-h"}, wantCode: 0, wantStdout: "md-renewed DOMAIN"},
		{name: "help lists the hint", args: []string{"help"}, wantCode: 0, wantStdout: "Run paddock help <command>"},
		{name: "backup plan without name", args: []string{"backup", "plan", "add"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup plan bad name", args: []string{"backup", "plan", "add", "-x"}, wantCode: 1, wantStderr: "plan name"},
		{name: "backup plan unknown verb", args: []string{"backup", "plan", "rename", "nightly"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "backup plan add without schedule", args: []string{"backup", "plan", "add", "nightly"}, wantCode: 1, wantStderr: "needs -schedule"},
		{name: "restore-server without folder", args: []string{"backup", "restore-server"}, wantCode: 1, wantStderr: "usage: paddock backup"},
		{name: "restore-server without -yes", args: []string{"backup", "restore-server", "/var/backups/paddock/server/x"}, wantCode: 1,
			wantStdout: "Run it again with -yes", wantStderr: "-yes not given"},
		{name: "agent with stray argument", args: []string{"agent", "extra"}, wantCode: 1, wantStderr: "unexpected arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestEveryPlannedSubcommandExists(t *testing.T) {
	have := map[string]bool{}
	for _, c := range commands() {
		have[c.name] = true
	}
	for _, name := range []string{"agent", "web", "setup", "teardown", "reconcile", "admin", "agent-notify"} {
		if !have[name] {
			t.Errorf("subcommand %q missing", name)
		}
	}
}
