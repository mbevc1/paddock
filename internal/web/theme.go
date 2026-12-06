package web

import (
	"net/http"
	"slices"
)

const (
	themeCookie = "theme"
	themeSystem = "system"
	// themeMaxAge keeps a chosen theme for a year on this browser.
	themeMaxAge = 365 * 24 * 60 * 60
)

// themes are the choices the header offers; system follows the browser's preference.
var themes = []string{themeSystem, "light", "dark"}

func (s *Server) themeRoutes(rt *Router) {
	rt.Handle(Route{Method: "POST", Pattern: "/theme", Perm: PermSelf, Handler: s.setTheme})
}

// themeOf returns the theme this browser chose, or system.
func themeOf(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && slices.Contains(themes, c.Value) {
		return c.Value
	}
	return themeSystem
}

// setTheme keeps the choice in a cookie, so the server renders the page in it and no script
// has to repaint it after load. app.js switches without this request and writes the same
// cookie, so the cookie is not HttpOnly.
func (s *Server) setTheme(w http.ResponseWriter, r *http.Request) {
	theme := r.PostFormValue("theme")
	if !slices.Contains(themes, theme) {
		http.Error(w, "unknown theme", http.StatusBadRequest)
		return
	}
	c := &http.Cookie{Name: themeCookie, Value: theme, Path: "/", Secure: true, // #nosec G124 -- app.js writes it too; it holds no secret.
		SameSite: http.SameSiteLaxMode, MaxAge: themeMaxAge}
	if theme == themeSystem {
		c.Value, c.MaxAge = "", -1
	}
	http.SetCookie(w, c)
	http.Redirect(w, r, formNext(r, "/"), http.StatusSeeOther)
}
