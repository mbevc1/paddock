package web

import (
	"errors"
	"net/http"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

var (
	errTypedAndGenerated = errors.New("type a password or tick Generate a password, not both")
	errNoPassword        = errors.New("type a password or tick Generate a password")
)

// sftpPassword returns the password an SFTP form sets: the one typed, or a new random one when
// its Generate box is ticked, which generated reports. Only a form that may set none, such as
// one creating an account with a key alone, passes required false.
func sftpPassword(r *http.Request, required bool) (password string, generated bool, err error) {
	typed := r.PostFormValue("password")
	if r.PostFormValue("generate") == "" {
		if required && typed == "" {
			return "", false, errNoPassword
		}
		return typed, false, nil
	}
	if typed != "" {
		return "", false, errTypedAndGenerated
	}
	password, err = auth.RandomPassword()
	return password, err == nil, err
}

// sftpPasswordFailed answers a form whose password could not be read or made.
func (s *Server) sftpPasswordFailed(w http.ResponseWriter, r *http.Request, back string, err error) {
	switch {
	case errors.Is(err, errTypedAndGenerated):
		redirectError(w, r, back, "Type a password or tick Generate a password, not both.")
		return
	case errors.Is(err, errNoPassword):
		redirectError(w, r, back, "Type a password or tick Generate a password.")
		return
	}
	s.serverError(w, r, err)
}

// startJobShowingPassword starts a job that sets a generated password, and shows the password
// on the job's page. The page stays when the job ends, so the password is not lost to the
// redirect that otherwise follows.
func (s *Server) startJobShowingPassword(w http.ResponseWriter, r *http.Request, op string, args any, back, next string, secret OneTimePassword) {
	var job api.JobResult
	if err := s.agentCall(r, op, args, &job); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	d, ok := s.jobData(w, r, job.JobID, safeNext(next))
	if !ok {
		return
	}
	d.Keep, d.Secret = true, &secret
	s.render(w, r, http.StatusOK, "job.html", Page{Title: "Working", Data: d})
}
