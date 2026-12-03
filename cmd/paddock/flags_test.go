package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		args          []string
		floor, socket string
		quiet         bool
		rest          []string
	}{
		{args: []string{"/mnt", "-floor", "10"}, floor: "10", rest: []string{"/mnt"}},
		{args: []string{"-floor", "10", "/mnt"}, floor: "10", rest: []string{"/mnt"}},
		{args: []string{"/mnt", "-floor=10", "-quiet", "x"}, floor: "10", quiet: true, rest: []string{"/mnt", "x"}},
		{args: []string{"a", "--socket", "/s", "b"}, socket: "/s", rest: []string{"a", "b"}},
		{args: []string{"a", "-floor", "-1"}, floor: "-1", rest: []string{"a"}},
		{args: []string{"a", "--", "-floor", "5"}, rest: []string{"a", "-floor", "5"}},
		{args: []string{"-", "b"}, rest: []string{"-", "b"}},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		floor := fs.String("floor", "", "")
		socket := fs.String("socket", "", "")
		quiet := fs.Bool("quiet", false, "")
		if err := parseArgs(fs, tc.args); err != nil {
			t.Fatalf("%q: %v", tc.args, err)
		}
		if *floor != tc.floor || *socket != tc.socket || *quiet != tc.quiet || !slices.Equal(fs.Args(), tc.rest) {
			t.Errorf("%q: floor %q socket %q quiet %v rest %q", tc.args, *floor, *socket, *quiet, fs.Args())
		}
	}

	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := parseArgs(fs, []string{"a", "-nope"}); err == nil || !strings.Contains(err.Error(), "-nope") {
		t.Errorf("an unknown flag after a positional = %v", err)
	}
}

func TestNewFlagsHelp(t *testing.T) {
	var out bytes.Buffer
	fs := newFlags("reconcile", "paddock reconcile -all", "Re-render and re-apply everything.", &out)
	fs.Bool("all", false, "reconcile every vhost")
	if err := parseArgs(fs, []string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h = %v", err)
	}
	for _, want := range []string{"Usage: paddock reconcile -all\n\nRe-render and re-apply everything.\n", "Flags:\n", "-all", "reconcile every vhost"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help lacks %q:\n%s", want, out.String())
		}
	}
}
