//go:build !linux

package peer

import "errors"

// NewWgctrlManager is only available on Linux, where the control-plane
// gateway manages kernel WireGuard interfaces via netlink. Other platforms
// use the embedded fake manager (dev mode) or a remote gateway agent.
func NewWgctrlManager(string) (Manager, error) {
	return nil, errors.New("peer: kernel WireGuard management requires Linux")
}
