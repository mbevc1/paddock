package web

import (
	"net/http"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

const sftpPath = "/sftp"

func (s *Server) ownerAccountRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: sftpPath, Perm: PermAccess, Handler: s.ownerAccountPage})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath, Perm: PermAccess, StepUp: true, Secret: true, Handler: s.createOwnerAccount})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/delete", Perm: PermAccess, StepUp: true, Handler: s.deleteOwnerAccount})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/password", Perm: PermAccess, StepUp: true, Secret: true, Handler: s.setOwnerAccountPassword})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/keys", Perm: PermAccess, StepUp: true, Handler: s.addOwnerAccountKey})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/keys/remove", Perm: PermAccess, StepUp: true, Handler: s.removeOwnerAccountKey})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/library/enable", Perm: PermAccess, StepUp: true, Handler: s.enableOwnerLibrary})
	rt.Handle(Route{Method: "POST", Pattern: sftpPath + "/library/disable", Perm: PermAccess, StepUp: true, Handler: s.disableOwnerLibrary})
}

// OwnerAccountData is what the SFTP page shows.
type OwnerAccountData struct {
	ops.OwnerAccountDetail
	Host     string
	HostKeys []ops.HostKeyView
}

// accountOwnerID returns the owner whose SFTP account the session manages, or 0 for an admin
// acting as no owner.
func accountOwnerID(r *http.Request) int64 {
	return identityFrom(r).Actor().OwnerID
}

// needsOwner sends an admin acting as no owner to the owners list.
func needsOwner(w http.ResponseWriter, r *http.Request) bool {
	if accountOwnerID(r) != 0 {
		return false
	}
	redirectError(w, r, "/admin/owners", "Act as an owner to manage their SFTP account.")
	return true
}

func (s *Server) ownerAccountPage(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	data := OwnerAccountData{Host: s.cfg.Hostname}
	if err := s.agentCall(r, "owner.account.get", ops.OwnerAccountArgs{OwnerID: accountOwnerID(r)}, &data.OwnerAccountDetail); err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return
	}
	if data.Exists {
		if err := s.agentCall(r, "host.ssh.keys", struct{}{}, &data.HostKeys); err != nil {
			s.log.Warn("reading SSH host keys failed", "err", err)
		}
	}
	s.render(w, r, http.StatusOK, "sftp.html", Page{Title: "SFTP account", Data: data})
}

func (s *Server) createOwnerAccount(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	args := ops.OwnerAccountArgs{OwnerID: accountOwnerID(r), Password: r.PostFormValue("password")}
	if k := strings.TrimSpace(r.PostFormValue("key")); k != "" {
		args.Keys = []string{k}
	}
	s.startJob(w, r, "owner.account.create", args, sftpPath, sftpPath)
}

func (s *Server) deleteOwnerAccount(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	s.startJob(w, r, "owner.account.delete", ops.OwnerAccountArgs{OwnerID: accountOwnerID(r)}, sftpPath, sftpPath)
}

func (s *Server) setOwnerAccountPassword(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	s.ownerAccountAction(w, r, "owner.account.password", ops.OwnerAccountArgs{OwnerID: accountOwnerID(r), Password: r.PostFormValue("password")}, "SFTP password changed.")
}

func (s *Server) addOwnerAccountKey(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	args := ops.OwnerAccountKeyArgs{OwnerID: accountOwnerID(r), PublicKey: strings.TrimSpace(r.PostFormValue("key"))}
	s.ownerAccountAction(w, r, "owner.account.key.add", args, "Key added.")
}

func (s *Server) removeOwnerAccountKey(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	args := ops.OwnerAccountKeyArgs{OwnerID: accountOwnerID(r), PublicKey: r.PostFormValue("key")}
	s.ownerAccountAction(w, r, "owner.account.key.remove", args, "Key removed.")
}

func (s *Server) enableOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	s.startJob(w, r, "owner.library.enable", ops.OwnerAccountArgs{OwnerID: accountOwnerID(r)}, sftpPath, sftpPath)
}

func (s *Server) disableOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	if needsOwner(w, r) {
		return
	}
	s.startJob(w, r, "owner.library.disable", ops.OwnerAccountArgs{OwnerID: accountOwnerID(r)}, sftpPath, sftpPath)
}

func (s *Server) ownerAccountAction(w http.ResponseWriter, r *http.Request, op string, args any, flash string) {
	if err := s.agentCall(r, op, args, nil); err != nil {
		s.agentFailed(w, r, sftpPath, err)
		return
	}
	redirectFlash(w, r, sftpPath, flash)
}
