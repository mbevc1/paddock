package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/web/store"
)

// carryPrefix marks the confirm page's copies of the form the check interrupted.
const carryPrefix = "carry."

// Bounds on the form a check carries; a larger one is not carried, and the user submits it again.
const (
	maxCarriedFields = 1024
	maxCarriedBytes  = 64 << 10
)

// FormField is one field of a form the confirm page carries.
type FormField struct{ Name, Value string }

// StepUpData is the confirm page. Action and Fields repeat the interrupted request once the
// check passes; without an Action the page returns to Next.
type StepUpData struct {
	Next   string
	Action string
	Fields []FormField
	// TooLarge is whether the interrupted form was too large to carry.
	TooLarge bool
	// TOTP offers a code from the user's authenticator in place of the password.
	TOTP bool
	// CodeOnly asks an admin for the code alone: an admin's authenticator is enough.
	CodeOnly bool
}

// carriedField reports whether a field may travel through the confirm page: secrets and the
// CSRF token, which the page sets afresh, stay behind.
func carriedField(name string) bool {
	lower := strings.ToLower(name)
	return name != csrfField && name != "totp" && !strings.Contains(lower, "password")
}

// formFields returns the fields of form that the confirm page carries, and false when there are
// too many or they are too large.
func formFields(form map[string][]string, name func(string) (string, bool)) ([]FormField, bool) {
	var out []FormField
	size := 0
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		n, ok := name(k)
		if !ok || !carriedField(n) {
			continue
		}
		for _, v := range form[k] {
			size += len(n) + len(v)
			out = append(out, FormField{Name: n, Value: v})
		}
	}
	if len(out) > maxCarriedFields || size > maxCarriedBytes {
		return nil, false
	}
	return out, true
}

// carry makes the page repeat a request to action with the fields of form, or nothing at all
// when it cannot carry them: a form without its fields could ask for something else.
func (d *StepUpData) carry(action string, form map[string][]string, name func(string) (string, bool)) {
	fields, ok := formFields(form, name)
	if !ok {
		d.TooLarge = true
		return
	}
	d.Action, d.Fields = action, fields
}

func hasTOTP(u store.User) bool { return u.Role == store.RoleAdmin || u.TOTPSecret != nil }

// askStepUp answers a request whose session needs a fresh check with the confirm page, which
// repeats the request once the check passes. A secret route's request is not repeated: the
// page returns to where the user was, and they submit the form again.
func (s *Server) askStepUp(w http.ResponseWriter, r *http.Request, secret bool) {
	u := identityFrom(r).User
	d := StepUpData{Next: localReferer(r), TOTP: hasTOTP(u), CodeOnly: u.Role == store.RoleAdmin}
	if !secret {
		d.carry(safeNext(r.URL.Path), r.PostForm, func(k string) (string, bool) { return k, true })
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "reauth.html", Page{Title: "Confirm it is you", Data: d})
}

// stepUpFromForm rebuilds the confirm page's state from its own submission.
func stepUpFromForm(r *http.Request, u store.User) StepUpData {
	d := StepUpData{Next: safeNext(r.PostFormValue("next")), TOTP: hasTOTP(u), CodeOnly: u.Role == store.RoleAdmin}
	if a := r.PostFormValue("action"); a != "" && safeNext(a) == a {
		d.carry(a, r.PostForm, func(k string) (string, bool) { return strings.CutPrefix(k, carryPrefix) })
	}
	return d
}
