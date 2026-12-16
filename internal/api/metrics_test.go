package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
)

type metricsStore struct {
	*memStore
	counts store.DashboardCounts
	err    error
}

type failingMetricsGatewayStore struct {
	*fakeGatewayStore
	err error
}

func (g failingMetricsGatewayStore) List(context.Context) ([]store.Gateway, error) { return nil, g.err }

func (m *metricsStore) DashboardCounts(context.Context) (store.DashboardCounts, error) {
	return m.counts, m.err
}

type blockingMetricsStore struct {
	*memStore
	entered chan struct{}
}

func (m *blockingMetricsStore) DashboardCounts(ctx context.Context) (store.DashboardCounts, error) {
	close(m.entered)
	<-ctx.Done()
	return store.DashboardCounts{}, ctx.Err()
}

func TestMetricsScrapeDeadlineWaitsForStoreContext(t *testing.T) {
	ms := &blockingMetricsStore{memStore: newMemStore(), entered: make(chan struct{})}
	s := New(config.Default(), &fakeAuth{}, ms, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	started := make(chan struct{})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		close(started)
		rr := httptest.NewRecorder()
		s.MetricsHandler(20*time.Millisecond).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		done <- rr
	}()
	<-started
	<-ms.entered
	select {
	case rr := <-done:
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("canceled scrape status=%d body=%s", rr.Code, rr.Body.String())
		}
	case <-time.After(time.Second):
		t.Fatal("scrape did not return after store observed canceled context")
	}
}

func TestMetricsPortAlreadyInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = net.Listen("tcp", ln.Addr().String())
	if err == nil {
		t.Fatal("second listener unexpectedly bound occupied metrics address")
	}
}

func TestMetricsScrapeSnapshotAndFailure(t *testing.T) {
	ms := &metricsStore{memStore: newMemStore(), counts: store.DashboardCounts{SessionsActive: 7, PeersActive: 9}}
	gs := newFakeGatewayStore()
	gs.gateways["private-id"] = store.Gateway{ID: "private-id", Name: "private-name", Status: "online", LastSeen: time.Now(), FailedCommands: 3}
	gs.gateways["stale-id"] = store.Gateway{ID: "stale-id", Name: "stale-name", Status: "offline", FailedCommands: 0}
	cfg := config.Default()
	s := New(cfg, &fakeAuth{}, ms, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)
	rr := httptest.NewRecorder()
	s.MetricsHandler(time.Second).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rr.Body.String()
	for _, sample := range []string{"bastio_sessions_active 7", "bastio_peers_active 9", "bastio_gateways_stale 1", "bastio_gateways_with_failed_commands 1"} {
		if !strings.Contains(body, sample) {
			t.Errorf("missing %q in scrape:\n%s", sample, body)
		}
	}
	if !strings.Contains(body, "# TYPE bastio_maintenance_failures_total counter") || !strings.Contains(body, "# TYPE bastio_reaper_failures_total counter") || !strings.Contains(body, "# TYPE bastio_lease_ensure_failures_total counter") || !strings.Contains(body, "# TYPE bastio_lease_owner_conflicts_total counter") {
		t.Fatalf("missing bounded process-local failure signals:\n%s", body)
	}
	if strings.Contains(body, "private-id") || strings.Contains(body, "private-name") || rr.Code != http.StatusOK {
		t.Fatalf("sensitive gateway identity leaked or status=%d: %s", rr.Code, body)
	}
	ms.err = context.DeadlineExceeded
	rr = httptest.NewRecorder()
	s.MetricsHandler(time.Second).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), "bastio_sessions_active") {
		t.Fatalf("DB failure became partial/zero snapshot: status=%d body=%s", rr.Code, rr.Body.String())
	}
	gatewayFailure := failingMetricsGatewayStore{fakeGatewayStore: newFakeGatewayStore(), err: context.DeadlineExceeded}
	s.SetGateways(gatewayFailure, nil, nil)
	rr = httptest.NewRecorder()
	s.MetricsHandler(time.Second).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("gateway snapshot failure status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestMetricsDisabledAndBoundedDeadline(t *testing.T) {
	cfg := config.Default()
	if cfg.Monitoring.Addr != "" {
		t.Fatal("listener must default disabled")
	}
	ms := &metricsStore{memStore: newMemStore()}
	s := New(cfg, &fakeAuth{}, ms, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(ctx)
	s.MetricsHandler(time.Second).ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("canceled snapshot status=%d", rr.Code)
	}
}
