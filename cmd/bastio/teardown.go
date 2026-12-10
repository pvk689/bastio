package main

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl"
)

var (
	// verifyWireGuardDevice is injectable so the tampered-state tests do not
	// need CAP_NET_ADMIN or real WireGuard devices.
	verifyWireGuardDevice = defaultVerifyWireGuardDevice
	interfaceExists       = func(name string) bool {
		_, err := net.InterfaceByName(name)
		return err == nil
	}
)

// defaultVerifyWireGuardDevice proves an interface is a WireGuard device and
// that it belongs to this session before root deletes it. This blocks a
// tampered state.json that names eth0 or another user's tunnel.
func defaultVerifyWireGuardDevice(iface, wantPublicKey string) error {
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("verify %s is a WireGuard device: %w", iface, err)
	}
	defer c.Close()
	d, err := c.Device(iface)
	if err != nil {
		return fmt.Errorf("refusing to tear down %s: not a WireGuard interface (%v)", iface, err)
	}
	if d.PublicKey.String() != wantPublicKey {
		return fmt.Errorf("refusing to tear down %s: its public key does not match this session", iface)
	}
	return nil
}

func restoreForProfile(p stateProfile) tunnel.Restore {
	return tunnel.Restore{
		Endpoint: p.Endpoint,
		UpInfo: tunnel.UpInfo{
			EndpointIPs: p.EndpointIPs, Gateway4: p.Gateway4, Dev4: p.Dev4,
			Gateway6: p.Gateway6, Dev6: p.Dev6, DNSService: p.DNSService,
			DNSResolved: p.DNSResolved,
		},
	}
}

// verifiedTeardown tears down the interfaces from the root-owned session only
// after each one is verified to be a WireGuard link carrying the recorded
// public key. A missing link is already torn down and is skipped. In dry mode
// it only renders the commands and performs no privileged action.
func verifiedTeardown(ctx context.Context, errOut io.Writer, ps privSession, dry bool) error {
	mgr := newTunnelManager(errOut)
	mgr.Warn = errOut
	mgr.AdoptFile = invoker.Adopt
	for _, p := range ps.Profiles {
		iface := p.Interface
		if !tunnel.ValidInterfaceName(iface) {
			return fmt.Errorf("refusing to tear down invalid interface name %q from the privileged session", iface)
		}
		if !dry && !interfaceExists(iface) {
			continue
		}
		if !dry {
			if err := verifyWireGuardDevice(iface, ps.PublicKey); err != nil {
				return err
			}
		}
		if err := mgr.DownRestore(ctx, iface, restoreForProfile(p), dry); err != nil {
			return fmt.Errorf("tear down %s: %w", iface, err)
		}
	}
	return nil
}

// liveRecordedInterfaces returns the interface names in st that still exist.
// It is used only to refuse an unverified root teardown, never to act on
// values from user-writable state.
func liveRecordedInterfaces(st state) []string {
	var live []string
	for _, iface := range stateInterfaces(st) {
		if tunnel.ValidInterfaceName(iface) && interfaceExists(iface) {
			live = append(live, iface)
		}
	}
	return live
}
