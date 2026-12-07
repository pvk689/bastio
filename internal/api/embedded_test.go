package api

import (
	"testing"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
)

// BASTIO_EMBEDDED_DATAPLANE=0: a plan served by the embedded gateway is refused
// up front; a plan served by a remote gateway is fine.
func TestEmbeddedPlansRefusedWhenDisabled(t *testing.T) {
	embedded := []profilePlan{{dests: []string{"10.0.0.0/8"}}}
	remote := []profilePlan{{gateway: &store.Gateway{ID: "g1"}, dests: []string{"10.0.0.0/8"}}}
	mixed := append(append([]profilePlan{}, remote...), embedded...)

	off := &Server{manager: peer.NewDisabledManager()}
	if !off.embeddedPlansRefused(embedded) || !off.embeddedPlansRefused(mixed) {
		t.Fatal("embedded plan must be refused in control-plane-only mode")
	}
	if off.embeddedPlansRefused(remote) {
		t.Fatal("gateway-only plan must be accepted in control-plane-only mode")
	}
	on := &Server{manager: peer.NewFakeManager()}
	if on.embeddedPlansRefused(embedded) {
		t.Fatal("embedded plan must stay allowed when the data plane is on")
	}
}
