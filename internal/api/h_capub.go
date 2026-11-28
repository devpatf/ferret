package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"
)

// publicCAKey serves the target or host CA public key without authentication. Public keys are not
// secret (they end up in every target's sshd config and every client's known_hosts); exposing them
// lets provisioning tools (cloud-init, Ansible) fetch them: curl …/api/v1/ca/target.pub
func (s *Server) publicCAKey(w http.ResponseWriter, r *http.Request) {
	if s.o.CA == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "CA unavailable")
		return
	}
	var k ssh.PublicKey
	switch chi.URLParam(r, "which") {
	case "target":
		k = s.o.CA.TargetCAPublicKey()
	case "host":
		k = s.o.CA.HostCAPublicKey()
	default:
		writeErr(w, http.StatusNotFound, CodeNotFound, "unknown CA")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(ssh.MarshalAuthorizedKey(k))
}
