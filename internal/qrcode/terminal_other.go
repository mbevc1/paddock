//go:build !linux

package qrcode

import "io"

// IsTerminal reports false where Paddock does not run.
func IsTerminal(io.Writer) bool { return false }
