package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/web/store"
)

// carryPrefix marks the confirm page's copies of the form the check interrupted.
const carryPrefix = "carry."

// A form with a secret asks for the check inline, in these fields, so it goes through in one
// submission: the confirm page does not repeat a secret.
const (
	confirmCodeField     = "confirm_code"
	confirmPasswordField = "confirm_password"
)

// Bounds on the form a check carries; a larger one is not carried, and the user submits it again.
const (
	maxCarriedFields = 64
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
	// TOTP offers a code from the user's authenticator in place of the password.
	TOTP bool
}

// carriedField reports whether a field may travel through the confirm page: secrets and the
// CSRF token, which the page sets afresh, stay behind.
func carriedField(name string) bool {
	lower := strings.ToLower(name)
	return name != csrfField && name != "totp" && name != confirmCodeField && !strings.Contains(lower, "password")
}

// formFields returns the fields of form that the confirm page carries, or nil when there are
// too many or they are too large.
func formFields(form map[string][]string, name func(string) (string, bool)) []FormField {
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
		return nil
	}
	return out
}

func hasTOTP(u store.User) bool { return u.Role == store.RoleAdmin || u.TOTPSecret != nil }

// askStepUp answers a request whose session needs a fresh check with the confirm page, which
// repeats the request once the check passes. A secret route's request is not repeated: the
// page returns to where the user was, and they submit the form again.
func (s *Server) askStepUp(w http.ResponseWriter, r *http.Request, secret bool) {
	d := StepUpData{Next: localReferer(r), TOTP: hasTOTP(identityFrom(r).User)}
	if !secret {
		d.Action = safeNext(r.URL.Path)
		d.Fields = formFields(r.PostForm, func(k string) (string, bool) { return k, true })
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "reauth.html", Page{Title: "Confirm it is you", Data: d})
}

// stepUpFromForm rebuilds the confirm page's state from its own submission.
func stepUpFromForm(r *http.Request, u store.User) StepUpData {
	d := StepUpData{Next: safeNext(r.PostFormValue("next")), TOTP: hasTOTP(u)}
	if a := r.PostFormValue("action"); a != "" && safeNext(a) == a {
		d.Action = a
		d.Fields = formFields(r.PostForm, func(k string) (string, bool) { return strings.CutPrefix(k, carryPrefix) })
	}
	return d
}
