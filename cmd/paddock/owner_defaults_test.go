package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

func TestOwnerDefaultArg(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		ok          bool
	}{
		{"max_vhosts", "3", true}, {"disk_mb", "5120", true}, {"max_mail_per_hour", "40", true}, {"max_mail_per_day", "0", true}, {"max_collaborators", "5", true}, {"php_versions", "8.3,8.4", true}, {"php_versions", "all", true},
		{"max_vhosts", "x", false}, {"max_vhosts", "-1", false}, {"bogus", "1", false}, {"php_versions", "", false},
	} {
		_, err := ownerDefaultArg(tc.name, tc.value)
		if (err == nil) != tc.ok {
			t.Errorf("ownerDefaultArg(%q, %q) = %v", tc.name, tc.value, err)
		}
	}
	a, _ := ownerDefaultArg("php_versions", "all")
	if a.PHPVersions == nil || len(*a.PHPVersions) != 0 {
		t.Errorf("all = %+v, want an empty list", a.PHPVersions)
	}
	a, _ = ownerDefaultArg("php_versions", "8.3, 8.4")
	if a.PHPVersions == nil || strings.Join(*a.PHPVersions, ",") != "8.3,8.4" {
		t.Errorf("8.3, 8.4 = %+v", a.PHPVersions)
	}
}

func TestOwnerDefaultsCommand(t *testing.T) {
	view := ops.LimitsView{MaxVhosts: 1, DiskMB: 10240, MaxDatabases: 1, MaxDBUsers: 1, MaxAccessAccounts: 1, MemoryMaxMB: 2048,
		CPUQuotaPct: 200, TasksMax: 512, PMMaxChildren: 10, MaxUserConnections: 20, MaxCronJobs: 5, MaxMailPerHour: 100, MaxMailPerDay: 500,
		MaxCollaborators: 3}
	var sent ops.LimitsArgs
	socket := serveOps(t,
		agent.Op{Name: "owner.defaults.get", Class: agent.ClassAdmin, Root: true, Handler: func(context.Context, *agent.Call) (any, error) { return view, nil }},
		agent.Op{Name: "owner.defaults.set", Class: agent.ClassAdmin, Root: true, Handler: func(_ context.Context, c *agent.Call) (any, error) {
			if err := json.Unmarshal(c.Args, &sent); err != nil {
				return nil, err
			}
			v := view
			v.MaxVhosts = *sent.MaxVhosts
			return v, nil
		}},
	)
	code, out, errOut := runCLI(t, "owner-defaults", "-socket", socket)
	if code != 0 || !strings.Contains(out, "max_vhosts            1\n") || !strings.Contains(out, "php_versions          all installed\n") ||
		!strings.Contains(out, "max_mail_per_hour     100\n") || !strings.Contains(out, "max_mail_per_day      500\n") ||
		!strings.Contains(out, "max_collaborators     3\n") {
		t.Errorf("listing: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "owner-defaults", "set", "max_vhosts", "3", "-socket", socket)
	if code != 0 || sent.MaxVhosts == nil || *sent.MaxVhosts != 3 || !strings.Contains(out, "max_vhosts            3\n") {
		t.Errorf("set: code %d, sent %+v, stdout %q, stderr %q", code, sent, out, errOut)
	}
	for _, args := range [][]string{{"owner-defaults", "set", "max_vhosts"}, {"owner-defaults", "unset", "x", "1"}, {"owner-defaults", "extra"}} {
		if code, _, errOut := runCLI(t, args...); code != 1 || !strings.Contains(errOut, "usage: paddock owner-defaults") {
			t.Errorf("%q: code %d, stderr %q", args, code, errOut)
		}
	}
	if code, _, errOut := runCLI(t, "owner-defaults", "set", "max_vhosts", "x"); code != 1 || !strings.Contains(errOut, "whole number") {
		t.Errorf("a bad value: code %d, stderr %q", code, errOut)
	}
}
