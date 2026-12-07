package validate

import (
	"errors"
	"strings"
	"testing"
)

func TestRedirectURL(t *testing.T) {
	good := []struct {
		in       string
		keepPath bool
		want     string
	}{
		{"https://new.example.com", false, "https://new.example.com/"},
		{"https://new.example.com", true, "https://new.example.com/"},
		{"https://New.Example.com/blog", true, "https://new.example.com/blog/"},
		{"http://new.example.com:8080/a/b?x=1&y=2#top", false, "http://new.example.com:8080/a/b?x=1&y=2#top"},
		{"https://bücher.example/straße", false, "https://xn--bcher-kva.example/stra%C3%9Fe"},
		{"https://new.example.com/a%20b", false, "https://new.example.com/a%20b"},
		{"https://new.example.com/a b", false, "https://new.example.com/a%20b"},
		{`https://new.example.com/"x\y`, false, "https://new.example.com/%22x%5Cy"},
	}
	for _, c := range good {
		got, err := RedirectURL(c.in, c.keepPath)
		if err != nil || got != c.want {
			t.Errorf("RedirectURL(%q, %v) = %q, %v; want %q", c.in, c.keepPath, got, err, c.want)
		}
	}
	bad := []struct {
		in       string
		keepPath bool
	}{
		{"", false},
		{"new.example.com", false},
		{"/path", false},
		{"ftp://new.example.com/", false},
		{"javascript:alert(1)", false},
		{"https://user:pw@new.example.com/", false},
		{"https://192.0.2.1/", false},
		{"https://localhost/", false},
		{"https://new.example.com:0/", false},
		{"https://new.example.com:99999/", false},
		{"https://new.example.com:/", false},
		{"https://new.example.com/?q=1", true},
		{"https://new.example.com/#top", true},
		{"https://new.example.com/?", true},
		{"https://new.example.com/${HOME}", false},
		{"https://new.example.com/$1", false},
		{"https://new.example.com/?q=a\"b", false},
		{"https://new.example.com/?q=a b", false},
		{"https://new.example.com/\nRedirect", false},
		{"https://new.example.com/" + strings.Repeat("a", maxRedirectURL), false},
	}
	for _, c := range bad {
		if got, err := RedirectURL(c.in, c.keepPath); !errors.Is(err, ErrInvalid) {
			t.Errorf("RedirectURL(%q, %v) = %q, %v; want ErrInvalid", c.in, c.keepPath, got, err)
		}
	}
}

func TestRedirectCode(t *testing.T) {
	for _, c := range []int{301, 302} {
		if err := RedirectCode(c); err != nil {
			t.Errorf("RedirectCode(%d) = %v", c, err)
		}
	}
	for _, c := range []int{0, 200, 303, 307, 308} {
		if err := RedirectCode(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("RedirectCode(%d) = %v; want ErrInvalid", c, err)
		}
	}
}
