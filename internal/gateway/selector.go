// Package gateway selects a healthy remote gateway for a session.
package gateway

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

// Selector round-robins across healthy gateways, preferring the configured region.
type lister interface {
	List(context.Context) ([]store.Gateway, error)
}

type Selector struct {
	store      lister
	region     string
	staleAfter time.Duration
	next       atomic.Uint64
}

func New(gs lister, region string, staleAfter time.Duration) *Selector {
	if staleAfter <= 0 {
		staleAfter = 2 * time.Minute
	}
	return &Selector{store: gs, region: region, staleAfter: staleAfter}
}

// eligible splits live gateways into the configured region and the rest. Both
// Select (one gateway per session, e.g. full tunnel) and Healthy (all gateways
// for destination-aware profiles) use the exact same freshness rule.
func (s *Selector) eligible(ctx context.Context) (preferred, others []store.Gateway, err error) {
	if s == nil || s.store == nil {
		return nil, nil, nil
	}
	all, err := s.store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	for _, g := range all {
		if g.Status != "online" || g.LastSeen.IsZero() || now.Sub(g.LastSeen) > s.staleAfter {
			continue
		}
		if s.region != "" && g.Region == s.region {
			preferred = append(preferred, g)
		} else {
			others = append(others, g)
		}
	}
	return preferred, others, nil
}

// Select returns nil (no error) when no remote gateway is eligible, so the
// caller falls back to the embedded local gateway. Region preference and
// round-robin are unchanged by destination-aware profiles: a full-tunnel
// session still uses this path so it can only ever have one default route.
func (s *Selector) Select(ctx context.Context) (*store.Gateway, error) {
	return s.selectWhere(ctx, nil)
}

// SelectAuto returns the next eligible gateway whose admin-controlled
// auto_connect flag is set. A client that names no gateway must not be routed
// through a gateway an admin did not opt in, not even for a full tunnel.
func (s *Selector) SelectAuto(ctx context.Context) (*store.Gateway, error) {
	return s.selectWhere(ctx, func(g store.Gateway) bool { return g.AutoConnect })
}

func (s *Selector) selectWhere(ctx context.Context, keep func(store.Gateway) bool) (*store.Gateway, error) {
	preferred, others, err := s.eligible(ctx)
	if err != nil {
		return nil, err
	}
	filter := func(in []store.Gateway) []store.Gateway {
		if keep == nil {
			return in
		}
		out := make([]store.Gateway, 0, len(in))
		for _, g := range in {
			if keep(g) {
				out = append(out, g)
			}
		}
		return out
	}
	pool := filter(preferred)
	if len(pool) == 0 {
		pool = filter(others)
	}
	if len(pool) == 0 {
		return nil, nil
	}
	n := s.next.Add(1) - 1
	g := pool[n%uint64(len(pool))]
	return &g, nil
}

// Healthy returns every gateway eligible for a new peer, preferred region
// first. Destination-aware sessions may need one profile per gateway; unlike
// Select this does not round-robin because each gateway gets its own peer.
func (s *Selector) Healthy(ctx context.Context) ([]store.Gateway, error) {
	preferred, others, err := s.eligible(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.Gateway, 0, len(preferred)+len(others))
	out = append(out, preferred...)
	out = append(out, others...)
	return out, nil
}
