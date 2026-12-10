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

var errVersionUsage = errors.New("usage: paddock version [-agent] [-socket PATH]")

// currentBuild describes this binary; tests replace it.
var currentBuild = func() api.Build { return api.CurrentBuild(version) }

func runVersion(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("version", "paddock version [-agent]",
		"Print this binary's version, the commit it was built from and its Go toolchain. With -agent, also ask the running agent for its version, as root.", stderr)
	withAgent := fs.Bool("agent", false, "also print the running agent's version")
	socket := fs.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errVersionUsage
	}
	b := currentBuild()
	if _, err := fmt.Fprintf(stdout, "paddock %s\n", b.Version); err != nil {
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
		if _, err := fmt.Fprintf(stdout, "commit  %s\n", commit); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(stdout, "go      %s %s\n", b.Go, b.Platform); err != nil {
		return err
	}
	if !*withAgent {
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
	line := a.Version
	if a.Commit != "" {
		line += ", commit " + a.ShortCommit()
		if a.Modified {
			line += " (modified)"
		}
	}
	if _, err := fmt.Fprintf(stdout, "agent   %s, %s\n", line, a.Go); err != nil {
		return err
	}
	if a.Version != b.Version || a.Commit != b.Commit {
		_, err = fmt.Fprintln(stderr, "The agent runs a different build from this binary; restart it with: systemctl restart paddock-agent")
	}
	return err
}
