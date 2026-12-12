package main

import (
	"bufio"
	"errors"
	"os"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// webEnvPath is the panel's environment file, written by bootstrap; only root may change it.
const webEnvPath = "/etc/paddock/web.env"

// panelHostFrom reads PADDOCK_HOSTNAME from an environment file such as web.env.
func panelHostFrom(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed system path, or one a test gives.
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || key != "PADDOCK_HOSTNAME" {
			continue
		}
		return validate.Domain(strings.Trim(value, `"'`))
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("PADDOCK_HOSTNAME is not set")
}
