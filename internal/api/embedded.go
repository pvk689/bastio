package api

import "github.com/pvk689/bastio/internal/peer"

// embeddedDisabled reports control-plane-only mode (BASTIO_EMBEDDED_DATAPLANE=0):
// there is no local WireGuard interface, so every profile must be served by a
// remote gateway.
func (s *Server) embeddedDisabled() bool {
	_, off := s.manager.(peer.DisabledManager)
	return off
}

// embeddedPlansRefused is true when the session needs the embedded gateway but
// the control plane runs without one (no gateway declared the destinations, no
// healthy gateway for full tunnel). It is checked before any lease is taken so
// the caller gets a clear 503 instead of a half-provisioned session.
func (s *Server) embeddedPlansRefused(plans []profilePlan) bool {
	if !s.embeddedDisabled() {
		return false
	}
	for _, p := range plans {
		if p.gateway == nil {
			return true
		}
	}
	return false
}
