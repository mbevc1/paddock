package validate

import (
	"net/url"
	"strconv"
	"strings"
)

const maxRedirectURL = 2048

// RedirectURL checks the target of a redirect vhost and returns its canonical form: an
// absolute http or https URL to a host name, with non-ASCII characters percent-encoded.
// With keepPath the requested path is appended to the target, so it may carry no query or
// fragment and always ends in a slash.
func RedirectURL(raw string, keepPath bool) (string, error) {
	if raw == "" {
		return "", invalid("redirect URL is empty")
	}
	if len(raw) > maxRedirectURL {
		return "", invalid("redirect URL longer than %d bytes", maxRedirectURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", invalid("redirect URL is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", invalid("redirect URL must start with https:// or http://")
	}
	if u.Opaque != "" || u.User != nil {
		return "", invalid("redirect URL must not contain user information")
	}
	host, err := Domain(u.Hostname())
	if err != nil {
		return "", err
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return "", invalid("redirect URL port %q is out of range", port)
		}
		host += ":" + port
	} else if strings.HasSuffix(u.Host, ":") {
		return "", invalid("redirect URL has an empty port")
	}
	u.Host = host
	if u.Path == "" {
		u.Path = "/"
	}
	if keepPath {
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return "", invalid("a redirect that keeps the requested path cannot have a query or fragment")
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
			u.RawPath = ""
		}
	}
	out := u.String()
	if len(out) > maxRedirectURL {
		return "", invalid("redirect URL longer than %d bytes", maxRedirectURL)
	}
	// The URL lands in a quoted Apache argument, where these would end the quote, escape,
	// expand a variable, or name a RedirectMatch group.
	for i := 0; i < len(out); i++ {
		if c := out[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("\"\\$<>`'{}|^", c) >= 0 {
			return "", invalid("redirect URL contains %q; percent-encode it", string(c))
		}
	}
	return out, nil
}

// RedirectCode checks a redirect vhost's HTTP status: 301 (permanent) or 302 (temporary).
func RedirectCode(code int) error {
	if code != 301 && code != 302 {
		return invalid("redirect code must be 301 or 302")
	}
	return nil
}
