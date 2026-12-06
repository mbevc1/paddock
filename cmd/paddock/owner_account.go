package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
)

const (
	ownerAccountTimeout = 2 * time.Minute
	maxKeyFile          = 64 << 10
)

var errOwnerAccountUsage = errors.New("usage: paddock owner-account create OWNER [--key FILE] | remove OWNER")

// runOwnerAccount creates or removes an owner's SFTP account (§19.1), as root.
func runOwnerAccount(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set := newFlags("owner-account", "paddock owner-account create OWNER [--key FILE] | remove OWNER",
		"Create or remove the SFTP account of the owner named OWNER. The account, o plus the owner's\n"+
			"ID in five digits, logs in with the keys from --key (an authorized_keys file) and is locked\n"+
			"while the owner is disabled. Remove ends its sessions and deletes its jail and keys.", stderr)
	keyFile := set.String("key", "", "create only: authorized_keys file with the account's public keys")
	socket := set.String("socket", agent.SocketPath, "agent socket path")
	if err := parseArgs(set, args); err != nil {
		return err
	}
	if set.NArg() != 2 {
		return errOwnerAccountUsage
	}
	action, owner := set.Arg(0), set.Arg(1)
	if action != "create" && action != "remove" || action == "remove" && *keyFile != "" {
		return errOwnerAccountUsage
	}
	var keys []string
	if *keyFile != "" {
		var err error
		if keys, err = readKeyFile(*keyFile); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, ownerAccountTimeout)
	defer cancel()
	client, err := agent.Dial(ctx, *socket)
	if err != nil {
		return err
	}
	defer client.Close()
	if action == "remove" {
		if err := client.Call(ctx, "owner.account.delete", nil, "", ops.OwnerAccountArgs{Owner: owner}, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Removed the SFTP account of owner %s.\n", owner)
		return err
	}
	var v ops.OwnerAccountView
	if err := client.Call(ctx, "owner.account.create", nil, "", ops.OwnerAccountArgs{Owner: owner, Keys: keys}, &v); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, describeOwnerAccount(v))
	return err
}

func describeOwnerAccount(v ops.OwnerAccountView) string {
	keys := fmt.Sprintf("%d keys", v.Keys)
	if v.Keys == 1 {
		keys = "1 key"
	}
	return fmt.Sprintf("Created SFTP account %s (UID %d) for owner %s with %s. Its jail, /srv/jail/%s, stays\n"+
		"empty until the agent mounts the owner's vhosts in it, which a later version adds.",
		v.Account, v.UID, v.Owner, keys, v.Account)
}

// readKeyFile returns the key lines of an authorized_keys file, without blanks and comments.
// The agent checks each key.
func readKeyFile(path string) ([]string, error) {
	f, err := os.Open(path) // #nosec G304 -- root names the file.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var keys []string
	sc := bufio.NewScanner(io.LimitReader(f, maxKeyFile+1))
	read := 0
	for sc.Scan() {
		read += len(sc.Bytes()) + 1
		if read > maxKeyFile {
			return nil, fmt.Errorf("%s is larger than %d bytes", path, maxKeyFile)
		}
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s holds no keys", path)
	}
	return keys, nil
}
