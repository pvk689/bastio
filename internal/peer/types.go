package peer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Peer describes a single WireGuard peer from the control plane's point of
// view. AssignedIP is the tunnel address leased to the peer; AllowedIPs are
// the destinations the peer is allowed to reach.
type Peer struct {
	// ID is the server-assigned peer-row identity. Empty IDs are deliberately
	// excluded from telemetry; public keys and tunnel IPs can be reused.
	ID         string
	PublicKey  string
	AssignedIP net.IP
	AllowedIPs []string
}

// Telemetry is one bounded WireGuard counter snapshot for a server-identified
// peer. Endpoint addresses are intentionally omitted.
type Telemetry struct {
	PeerID            string
	ReceiveBytes      int64
	TransmitBytes     int64
	LastHandshakeTime time.Time
}

// TelemetrySource returns snapshots only for peers with a server-assigned ID.
type TelemetrySource interface {
	Telemetry(ctx context.Context, limit int) ([]Telemetry, error)
}

type IdentifiedPeerRemover interface {
	RemovePeerByID(ctx context.Context, publicKey, peerID string) error
}

// Manager registers and unregisters WireGuard peers on the tunnel interface.
type Manager interface {
	AddPeer(ctx context.Context, p Peer) error
	RemovePeer(ctx context.Context, publicKey string) error
	Close() error
}

// PeerSyncer is implemented by managers that can replace their whole peer set
// in one step. It is used on start: WireGuard peers survive a process restart
// in the kernel, so the control plane / gateway agent pushes the desired set,
// which re-installs missing peers and removes peers that have no database row.
type PeerSyncer interface {
	SyncPeers(ctx context.Context, peers []Peer) error
}

// FakeManager is an in-memory Manager useful for tests. It is safe for
// concurrent use and records the operations it has seen.
type FakeManager struct {
	mu        sync.Mutex
	peers     map[string]Peer
	ops       []string
	closeOnce sync.Once

	// LastError is the error from the most recent operation, if any.
	LastError error
}

// NewFakeManager returns an empty FakeManager.
func NewFakeManager() *FakeManager {
	return &FakeManager{peers: make(map[string]Peer)}
}

func (f *FakeManager) AddPeer(ctx context.Context, p Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "add:"+p.PublicKey)
	if err := ctx.Err(); err != nil {
		f.LastError = err
		return err
	}
	if p.PublicKey == "" {
		f.LastError = errors.New("peer: empty public key")
		return f.LastError
	}
	if _, exists := f.peers[p.PublicKey]; exists {
		f.LastError = fmt.Errorf("peer: duplicate public key %q", p.PublicKey)
		return f.LastError
	}
	f.peers[p.PublicKey] = clonePeer(p)
	f.LastError = nil
	return nil
}

func (f *FakeManager) RemovePeer(ctx context.Context, publicKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "remove:"+publicKey)
	if err := ctx.Err(); err != nil {
		f.LastError = err
		return err
	}
	if _, exists := f.peers[publicKey]; !exists {
		f.LastError = fmt.Errorf("peer: unknown public key %q", publicKey)
		return f.LastError
	}
	delete(f.peers, publicKey)
	f.LastError = nil
	return nil
}

func (f *FakeManager) RemovePeerByID(ctx context.Context, publicKey, peerID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		f.LastError = err
		return err
	}
	current, exists := f.peers[publicKey]
	if !exists || (peerID != "" && current.ID != peerID) {
		return nil
	}
	delete(f.peers, publicKey)
	return nil
}

// SyncPeers replaces the whole peer set (PeerSyncer).
func (f *FakeManager) SyncPeers(ctx context.Context, peers []Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "sync")
	if err := ctx.Err(); err != nil {
		f.LastError = err
		return err
	}
	next := make(map[string]Peer, len(peers))
	for _, p := range peers {
		next[p.PublicKey] = clonePeer(p)
	}
	f.peers = next
	f.LastError = nil
	return nil
}

func (f *FakeManager) Telemetry(ctx context.Context, limit int) ([]Telemetry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return []Telemetry{}, nil
	}
	out := make([]Telemetry, 0, min(limit, len(f.peers)))
	for _, p := range f.peers {
		if len(out) == limit {
			break
		}
		if p.ID != "" {
			out = append(out, Telemetry{PeerID: p.ID})
		}
	}
	return out, nil
}

func (f *FakeManager) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeOnce.Do(func() { f.ops = append(f.ops, "close") })
	return nil
}

// Peers returns a copy of the peers currently registered in the fake manager.
func (f *FakeManager) Peers() []Peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Peer, 0, len(f.peers))
	for _, p := range f.peers {
		out = append(out, clonePeer(p))
	}
	return out
}

// Ops returns a copy of the recorded operation log (e.g. "add:<pubkey>").
func (f *FakeManager) Ops() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func clonePeer(p Peer) Peer {
	out := Peer{ID: p.ID, PublicKey: p.PublicKey, AllowedIPs: append([]string(nil), p.AllowedIPs...)}
	if p.AssignedIP != nil {
		out.AssignedIP = append(net.IP(nil), p.AssignedIP...)
	}
	return out
}
