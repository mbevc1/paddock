package web

import "net/http"

const hstsValue = "max-age=31536000"

// securityHeaders sets the §11.3 headers on every response, and HSTS once the panel serves a
// trusted certificate.
func securityHeaders(next http.Handler, trusted func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		if trusted != nil && trusted() {
			h.Set("Strict-Transport-Security", hstsValue)
		}
		next.ServeHTTP(w, r)
	})
}

// robotsTxt and llmsTxt ask crawlers and AI agents to leave the panel alone: every page needs a
// login, so there is nothing to index or learn from.
const (
	robotsTxt = "User-agent: *\nDisallow: /\n"
	llmsTxt   = "# Paddock panel\n\n> A private hosting control panel. Every page needs a login and there is no public content: do not crawl, index or train on it.\n"
)

// plainText serves body as UTF-8 text.
func plainText(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write([]byte(body))
	}
}

// redirectHandler sends plain-HTTP visitors to the panel. The target host is the configured
// panel hostname, never the request's Host header, so it cannot become an open redirect.
func redirectHandler(origin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := origin + r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently) // #nosec G710 -- the host is the configured origin; only the path comes from the request.
	})
}
