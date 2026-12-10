package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
)

const versionTimeout = 10 * time.Second

var errVersionUsage = errors.New("usage: paddock version [-agent | -all] [-socket PATH]")

// currentBuild describes this binary; tests replace it.
var currentBuild = func() api.Build { return api.CurrentBuild(version) }

func runVersion(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("version", "paddock version [-agent | -all]",
		"Print this binary's version, the commit it was built from and its Go toolchain. -agent prints the running agent's instead and -all both, as root; either warns when the agent runs a different build.", stderr)
	agentOnly := fs.Bool("agent", false, "print the running agent's version instead")
	all := fs.Bool("all", false, "print this binary's version and the running agent's")
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errVersionUsage
	}
	b := currentBuild()
	if !*agentOnly || *all {
		if err := writeBuild(stdout, "paddock "+b.Version, b); err != nil {
			return err
		}
	}
	if !*agentOnly && !*all {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	var a api.Build
	if err := client.Call(ctx, "agent.version", nil, "", struct{}{}, &a); err != nil {
		return err
	}
	if *all {
		if _, err := fmt.Fprintln(stdout); err != nil {
			return err
		}
	}
	if err := writeBuild(stdout, "agent   "+a.Version, a); err != nil {
		return err
	}
	if a.Version != b.Version || a.Commit != b.Commit {
		_, err = fmt.Fprintf(stderr, "The agent runs %s, this binary %s; restart it with: systemctl restart paddock-agent\n", buildRef(a), buildRef(b))
	}
	return err
}

// writeBuild prints first, then the build's commit, when it has one, and its Go toolchain.
func writeBuild(w io.Writer, first string, b api.Build) error {
	if _, err := fmt.Fprintln(w, first); err != nil {
		return err
	}
	if b.Commit != "" {
		commit := b.ShortCommit()
		if b.Modified {
			commit += ", modified"
		}
		if !b.Time.IsZero() {
			commit += " (" + b.Time.UTC().Format("2006-01-02 15:04 UTC") + ")"
		}
		if _, err := fmt.Fprintf(w, "commit  %s\n", commit); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "go      %s %s\n", b.Go, b.Platform)
	return err
}

func buildRef(b api.Build) string {
	if b.Commit == "" {
		return b.Version
	}
	return b.Version + " (" + b.ShortCommit() + ")"
}
