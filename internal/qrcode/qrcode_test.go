package qrcode

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const uri = "otpauth://totp/Paddock:alice?algorithm=SHA1&digits=6&issuer=Paddock&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// want returns the encoder's modules for uri, framed by the quiet zone.
func want(t *testing.T) [][]bool {
	t.Helper()
	c, err := encode(uri)
	if err != nil {
		t.Fatal(err)
	}
	if c.Size < 21 || (c.Size-17)%4 != 0 {
		t.Fatalf("size %d is not a QR version's", c.Size)
	}
	n := c.Size + 2*quiet
	m := make([][]bool, n)
	for y := range m {
		m[y] = make([]bool, n)
		for x := range m[y] {
			m[y][x] = x >= quiet && y >= quiet && x < quiet+c.Size && y < quiet+c.Size && c.Black(x-quiet, y-quiet)
		}
	}
	return m
}

func same(t *testing.T, got, want [][]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d rows, want %d", len(got), len(want))
	}
	for y := range want {
		for x := range want[y] {
			if got[y][x] != want[y][x] {
				t.Fatalf("module (%d,%d) = %v, want %v", x, y, got[y][x], want[y][x])
			}
		}
	}
}

func TestSVGDrawsEveryModule(t *testing.T) {
	b, err := SVG(uri)
	if err != nil {
		t.Fatal(err)
	}
	w := want(t)
	n := len(w)
	s := string(b)
	if !strings.HasPrefix(s, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `+strconv.Itoa(n)+" "+strconv.Itoa(n)+`"`) {
		t.Fatalf("SVG starts %q", s[:80])
	}
	got := make([][]bool, n)
	for y := range got {
		got[y] = make([]bool, n)
	}
	for _, m := range regexp.MustCompile(`M(\d+) (\d+)h1v1h-1z`).FindAllStringSubmatch(s, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		got[y][x] = true
	}
	same(t, got, w)
}

func TestTerminalDrawsEveryModule(t *testing.T) {
	s, err := Terminal(uri)
	if err != nil {
		t.Fatal(err)
	}
	w := want(t)
	n := len(w)
	got := make([][]bool, n)
	for y := range got {
		got[y] = make([]bool, n)
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != (n+1)/2 {
		t.Fatalf("%d lines, want %d", len(lines), (n+1)/2)
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, blackOnWhite) || !strings.HasSuffix(line, reset) {
			t.Fatalf("line %d lacks its colors: %q", i, line)
		}
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(line, blackOnWhite), reset))
		if len(cells) != n {
			t.Fatalf("line %d has %d cells, want %d", i, len(cells), n)
		}
		for x, r := range cells {
			top, bottom := r == '█' || r == '▀', r == '█' || r == '▄'
			got[2*i][x] = top
			if 2*i+1 < n {
				got[2*i+1][x] = bottom
			} else if bottom {
				t.Fatalf("line %d draws below the code", i)
			}
		}
	}
	same(t, got, w)
}
