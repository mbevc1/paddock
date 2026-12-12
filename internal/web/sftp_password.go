package web

import (
	"net/http"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

// sftpPassword returns the password an SFTP form sets: the one typed, else a new random one when
// generate allows, which generated reports. A form creating an account with a key alone passes
// generate false, so the account takes no password.
func sftpPassword(r *http.Request, generate bool) (password string, generated bool, err error) {
	if typed := r.PostFormValue("password"); typed != "" || !generate {
		return typed, false, nil
	}
	password, err = auth.RandomPassword()
	return password, err == nil, err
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
