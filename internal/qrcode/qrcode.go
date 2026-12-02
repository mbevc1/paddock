// Package qrcode draws QR codes for authenticator setup: as SVG for the panel and as text for a
// terminal.
package qrcode

import (
	"fmt"
	"image/color"
	"strings"

	"github.com/boombuler/barcode/qr"
)

// quiet is the blank margin around the code, in modules, that scanners need to find it.
const quiet = 4

// code is an encoded QR code: Size modules a side, Black reporting each module.
type code struct {
	Size  int
	Black func(x, y int) bool
}

func encode(text string) (code, error) {
	b, err := qr.Encode(text, qr.M, qr.Auto)
	if err != nil {
		return code{}, fmt.Errorf("encoding a QR code: %w", err)
	}
	return code{Size: b.Bounds().Dx(), Black: func(x, y int) bool { return b.At(x, y) == color.Black }}, nil
}

// SVG returns text as a QR code in SVG, one unit per module, dark on white.
func SVG(text string) ([]byte, error) {
	c, err := encode(text)
	if err != nil {
		return nil, err
	}
	n := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := range c.Size {
		for x := range c.Size {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return []byte(b.String()), nil
}

// ANSI colors for Terminal: black on white, so the code reads the same on light and dark
// terminal themes.
const (
	blackOnWhite = "\x1b[30;47m"
	reset        = "\x1b[0m"
)

// Terminal returns text as a QR code drawn with half-block characters, two module rows per
// line, for a terminal that understands ANSI colors.
func Terminal(text string) (string, error) {
	c, err := encode(text)
	if err != nil {
		return "", err
	}
	black := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
	}
	n := c.Size + 2*quiet
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		b.WriteString(blackOnWhite)
		for x := range n {
			top, bottom := black(x, y), y+1 < n && black(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString(reset + "\n")
	}
	return b.String(), nil
}
