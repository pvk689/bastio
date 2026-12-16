package api

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

type metricsSnapshotStore interface {
	DashboardCounts(context.Context) (store.DashboardCounts, error)
}

type metricCounters struct {
	maintenanceFailures atomic.Uint64
	leaseFailures       atomic.Uint64
	leaseConflicts      atomic.Uint64
}

type metricGatewayStore interface {
	List(context.Context) ([]store.Gateway, error)
}

// MetricsHandler returns a bounded, aggregate snapshot. No identifiers from
// users, sessions, peers, or gateways are emitted as labels.
func (s *Server) MetricsHandler(timeout time.Duration) http.Handler {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if ctx.Err() != nil {
			http.Error(w, "metrics snapshot unavailable", http.StatusServiceUnavailable)
			return
		}
		db, ok := s.store.(metricsSnapshotStore)
		if !ok || ctx.Err() != nil {
			http.Error(w, "metrics snapshot unavailable", http.StatusServiceUnavailable)
			return
		}
		counts, err := db.DashboardCounts(ctx)
		if err != nil || ctx.Err() != nil {
			http.Error(w, "metrics snapshot unavailable", http.StatusServiceUnavailable)
			return
		}
		var gateways []store.Gateway
		if s.gateways != nil {
			gs, ok := s.gateways.(metricGatewayStore)
			if !ok {
				http.Error(w, "metrics snapshot unavailable", http.StatusServiceUnavailable)
				return
			}
			gateways, err = gs.List(ctx)
			if err != nil || ctx.Err() != nil {
				http.Error(w, "metrics snapshot unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		var stale, healthy, failed int
		now := time.Now()
		staleAfter := s.cfg.Gateway.StaleAfter
		if staleAfter <= 0 {
			staleAfter = 2 * time.Minute
		}
		for _, g := range gateways {
			if g.FailedCommands > 0 {
				failed++
			}
			if g.Status != "online" || g.LastSeen.IsZero() || now.Sub(g.LastSeen) > staleAfter {
				stale++
			} else {
				healthy++
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		writeGauge := func(name, help string, value int) {
			fmt.Fprintf(w, "# HELP bastio_%s %s\n# TYPE bastio_%s gauge\nbastio_%s %d\n", name, help, name, name, value)
		}
		writeGauge("sessions_active", "Active sessions on this control-plane snapshot.", counts.SessionsActive)
		writeGauge("peers_active", "Active peers on this control-plane snapshot.", counts.PeersActive)
		writeGauge("gateways_healthy", "Healthy gateways seen by this replica.", healthy)
		writeGauge("gateways_stale", "Offline or stale gateways seen by this replica.", stale)
		fmt.Fprintf(w, "# HELP bastio_gateways_with_failed_commands Gateways with one or more failed commands.\n# TYPE bastio_gateways_with_failed_commands gauge\nbastio_gateways_with_failed_commands %d\n", failed)
		fmt.Fprintf(w, "# HELP bastio_maintenance_failures_total Failed maintenance passes on this replica since process start.\n# TYPE bastio_maintenance_failures_total counter\nbastio_maintenance_failures_total %d\n", s.metrics.maintenanceFailures.Load())
		fmt.Fprintf(w, "# HELP bastio_lease_ensure_failures_total Failed lease ensures on this replica since process start.\n# TYPE bastio_lease_ensure_failures_total counter\nbastio_lease_ensure_failures_total %d\n", s.metrics.leaseFailures.Load())
		fmt.Fprintf(w, "# HELP bastio_lease_owner_conflicts_total Lease ownership conflicts observed on this replica since process start.\n# TYPE bastio_lease_owner_conflicts_total counter\nbastio_lease_owner_conflicts_total %d\n", s.metrics.leaseConflicts.Load())
		fmt.Fprintf(w, "# HELP bastio_reaper_failures_total Failed reaper ticks in this process since start.\n# TYPE bastio_reaper_failures_total counter\nbastio_reaper_failures_total %d\n", store.ReaperFailures())
	})
}
