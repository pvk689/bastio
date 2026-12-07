package peer

import (
	"context"
	"errors"
)

// ErrEmbeddedDisabled is returned when something asks the control plane to
// terminate WireGuard itself while BASTIO_EMBEDDED_DATAPLANE=0.
var ErrEmbeddedDisabled = errors.New("peer: embedded WireGuard data plane is disabled (control-plane-only mode)")

// DisabledManager is the Manager used when bastiod runs as a control plane only
// (BASTIO_EMBEDDED_DATAPLANE=0): all traffic terminates on remote bastiogw
// gateways. Unlike FakeManager it never pretends to provision a tunnel, so a
// session routed to the "embedded" gateway fails loudly instead of reporting a
// connected profile with no data plane behind it. RemovePeer is a no-op so
// cleanup paths stay idempotent.
type DisabledManager struct{}

// NewDisabledManager returns the control-plane-only Manager.
func NewDisabledManager() DisabledManager { return DisabledManager{} }

func (DisabledManager) AddPeer(context.Context, Peer) error      { return ErrEmbeddedDisabled }
func (DisabledManager) RemovePeer(context.Context, string) error { return nil }
func (DisabledManager) Close() error                             { return nil }
