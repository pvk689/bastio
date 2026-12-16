package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/pkg/client"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type telemetryTestSource struct {
	*peer.FakeManager
	samples []peer.Telemetry
}

type telemetrySteppingSource struct {
	*peer.FakeManager
	samples []peer.Telemetry
	index   int
}

func (s *telemetrySteppingSource) Telemetry(_ context.Context, limit int) ([]peer.Telemetry, error) {
	end := min(s.index+limit, len(s.samples))
	page := s.samples[s.index:end]
	s.index = end
	return page, nil
}

func (s telemetryTestSource) Telemetry(context.Context, int) ([]peer.Telemetry, error) {
	return s.samples, nil
}

type telemetryTestReporter struct{ got client.GatewayTelemetry }

func (r *telemetryTestReporter) GatewayReportTelemetry(_ context.Context, _ string, got client.GatewayTelemetry) error {
	r.got = got
	return nil
}

func TestGatewayTelemetryReportUsesOnlyIdentifiedSamples(t *testing.T) {
	reporter := &telemetryTestReporter{}
	source := telemetryTestSource{FakeManager: peer.NewFakeManager(), samples: []peer.Telemetry{
		{PeerID: "row-1", ReceiveBytes: 10, TransmitBytes: 20, LastHandshakeTime: time.Unix(100, 0)},
		{ReceiveBytes: 30, TransmitBytes: 40},
	}}
	reportGatewayTelemetryWithClient(context.Background(), reporter, "identity", source, source)
	if reporter.got.ProtocolVersion != 1 || len(reporter.got.Peers) != 1 || reporter.got.Peers[0].PeerID != "row-1" {
		t.Fatalf("reported telemetry = %+v", reporter.got)
	}
}

func TestGatewayTelemetrySendsAllBatchesAfterFailure(t *testing.T) {
	reporter := &batchTelemetryReporter{failFirst: true}
	samples := make([]peer.Telemetry, 530)
	for i := range samples {
		samples[i].PeerID = fmt.Sprintf("peer-%d", i)
	}
	source := &telemetrySteppingSource{FakeManager: peer.NewFakeManager(), samples: samples}
	reportGatewayTelemetryWithClient(context.Background(), reporter, "identity", source, source)
	if len(reporter.sizes) != 3 || reporter.sizes[0] != 256 || reporter.sizes[1] != 256 || reporter.sizes[2] != 18 {
		t.Fatalf("batch sizes = %v", reporter.sizes)
	}
	if reporter.received != 530 {
		t.Fatalf("samples reported after injected failure = %d, want 530", reporter.received)
	}
}

func TestGatewayTelemetryDeadlineAcrossPassesDoesNotStarveTail(t *testing.T) {
	const count = 530
	samples := make([]peer.Telemetry, count)
	for i := range samples {
		samples[i].PeerID = fmt.Sprintf("peer-%d", i)
	}
	seen := map[string]bool{}
	for pass := 0; pass < 4; pass++ {
		source := &telemetrySteppingSource{FakeManager: peer.NewFakeManager(), samples: samples}
		reporter := &deadlineBatchReporter{cancelAfterFirst: pass < 2}
		reportGatewayTelemetryWithClient(context.Background(), reporter, "identity", source, source)
		for _, batch := range reporter.batches {
			for _, sample := range batch {
				seen[sample.PeerID] = true
			}
		}
		if pass < 2 {
			// Model a deadline between batch one and batch two: the next pass
			// starts at the first sample after the one batch actually attempted.
			samples = samples[min(256, len(samples)):]
		} else {
			for _, batch := range reporter.batches {
				samples = samples[len(batch):]
			}
		}
	}
	if len(seen) != count {
		t.Fatalf("deadline-truncated passes covered %d/%d", len(seen), count)
	}
	if !seen["peer-529"] {
		t.Fatal("last peer was starved across repeated deadlines")
	}
}

type deadlineBatchReporter struct {
	batches          [][]client.GatewayPeerTelemetry
	cancelAfterFirst bool
}

func (r *deadlineBatchReporter) GatewayReportTelemetry(_ context.Context, _ string, report client.GatewayTelemetry) error {
	r.batches = append(r.batches, append([]client.GatewayPeerTelemetry(nil), report.Peers...))
	return nil
}

type batchTelemetryReporter struct {
	failFirst bool
	sizes     []int
	received  int
}

func (r *batchTelemetryReporter) GatewayReportTelemetry(_ context.Context, _ string, report client.GatewayTelemetry) error {
	r.sizes = append(r.sizes, len(report.Peers))
	r.received += len(report.Peers)
	if r.failFirst {
		r.failFirst = false
		return fmt.Errorf("injected failure")
	}
	return nil
}

func TestGatewayDeviceConfigUsesRegisteredKey(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := gatewayDeviceConfig(key, "gw.example.com:51820")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateKey == nil || *cfg.PrivateKey != key {
		t.Fatal("interface private key must be the registered gateway key")
	}
	if cfg.ListenPort == nil || *cfg.ListenPort != 51820 {
		t.Fatalf("listen port = %v, want 51820", cfg.ListenPort)
	}
	if _, err := gatewayDeviceConfig(key, "no-port"); err == nil {
		t.Fatal("endpoint without port must be rejected")
	}
}

func cmdWith(id int64, kind, payload string) client.GatewayCommand {
	return client.GatewayCommand{ID: id, Kind: kind, Payload: json.RawMessage(payload)}
}

func TestPlanBatchNeverAcksFailedCommands(t *testing.T) {
	commands := []client.GatewayCommand{
		{ID: 1, Kind: "peer_add"},
		{ID: 2, Kind: "firewall_apply"},
		{ID: 3, Kind: "peer_remove"},
	}
	attempts := map[int64]int{}
	plan := planBatch(commands, func(cmd client.GatewayCommand) error {
		if cmd.ID == 2 {
			return errors.New("transient")
		}
		return nil
	}, attempts)
	if len(plan.Acks) != 2 || plan.Acks[0] != 1 || plan.Acks[1] != 3 {
		t.Fatalf("acked IDs = %v, want [1 3]", plan.Acks)
	}
	if plan.Cursor != 1 {
		t.Fatalf("cursor = %d, want 1 (must not advance past failed command 2)", plan.Cursor)
	}
	if attempts[2] != 1 {
		t.Fatalf("failed command attempts = %d, want 1", attempts[2])
	}

	// The next poll uses `id > cursor`, so it still returns command 2; 1 and
	// 3 were acked and are no longer undelivered. It is retried and acked
	// only once it succeeds.
	plan = planBatch([]client.GatewayCommand{commands[1]}, func(client.GatewayCommand) error {
		return nil
	}, attempts)
	if len(plan.Acks) != 1 || plan.Acks[0] != 2 || plan.Cursor != 2 {
		t.Fatalf("retry acks/cursor = %v/%d, want [2]/2", plan.Acks, plan.Cursor)
	}
	if _, ok := attempts[2]; ok {
		t.Fatal("successful command should be removed from the retry tally")
	}
}

// a later command for the same target must wait for the earlier failed one.
func TestPlanBatchHoldsLaterCommandsForFailedTarget(t *testing.T) {
	commands := []client.GatewayCommand{
		cmdWith(1, "firewall_apply", `{"ip":"10.43.0.2","grants":[{"destinations":["0.0.0.0/0"]}]}`),
		cmdWith(2, "firewall_apply", `{"ip":"10.43.0.2","grants":[]}`),
		cmdWith(3, "firewall_remove", `{"ip":"10.43.0.2"}`),
		cmdWith(4, "firewall_apply", `{"ip":"10.43.0.9","grants":[]}`),
		cmdWith(5, "peer_remove", `{"public_key":"kA"}`),
	}
	var applied []int64
	attempts := map[int64]int{}
	plan := planBatch(commands, func(cmd client.GatewayCommand) error {
		applied = append(applied, cmd.ID)
		if cmd.ID == 1 {
			return errors.New("nft busy")
		}
		return nil
	}, attempts)
	if got := fmt.Sprint(applied); got != "[1 4 5]" {
		t.Fatalf("applied %s, want [1 4 5]: 2 and 3 target the failed 10.43.0.2 and must wait, "+
			"otherwise the retry of 1 would bring back the wider policy after 2/3", got)
	}
	if fmt.Sprint(plan.Acks) != "[4 5]" || plan.Cursor != 0 {
		t.Fatalf("acks=%v cursor=%d, want [4 5] and a cursor that stays before command 1", plan.Acks, plan.Cursor)
	}
	if attempts[2] != 0 || attempts[3] != 0 {
		t.Fatalf("held commands must not be charged a failed attempt: %v", attempts)
	}
}

// after maxApplyAttempts failures the command is dead-lettered (nack) so
// it leaves the poll window; it no longer blocks later commands or its target.
func TestPoisonCommandsDoNotWedgeQueue(t *testing.T) {
	poison := cmdWith(7, "peer_add", `{"public_key":"kP"}`)
	later := cmdWith(8, "peer_remove", `{"public_key":"kP"}`)
	attempts := map[int64]int{}
	applyFn := func(cmd client.GatewayCommand) error {
		if cmd.ID == 7 {
			return errors.New("bad payload")
		}
		return nil
	}
	for i := 1; i < maxApplyAttempts; i++ {
		plan := planBatch([]client.GatewayCommand{poison, later}, applyFn, attempts)
		if len(plan.Nacks) != 0 || len(plan.Acks) != 0 {
			t.Fatalf("attempt %d: nacks=%v acks=%v; the later same-target command must be held", i, plan.Nacks, plan.Acks)
		}
	}
	plan := planBatch([]client.GatewayCommand{poison, later}, applyFn, attempts)
	if fmt.Sprint(plan.Nacks) != "[7]" || fmt.Sprint(plan.Acks) != "[8]" {
		t.Fatalf("nacks=%v acks=%v, want 7 dead-lettered and the later command 8 applied", plan.Nacks, plan.Acks)
	}
	if plan.Cursor != 8 {
		t.Fatalf("a dead-lettered command is resolved, so the cursor passes it: %d, want 8", plan.Cursor)
	}
	// If the nack never reached the control plane the command comes back: it
	// is nacked again without being applied another five times.
	plan = planBatch([]client.GatewayCommand{poison}, func(client.GatewayCommand) error {
		t.Fatal("a command at the attempt limit must not be applied again")
		return nil
	}, map[int64]int{7: maxApplyAttempts})
	if fmt.Sprint(plan.Nacks) != "[7]" {
		t.Fatalf("re-nack = %v, want [7]", plan.Nacks)
	}
}

// 100+ poison commands used to fill the LIMIT-100 window forever.
func TestPoisonBatchIsDeadLetteredAndLaterCommandsRun(t *testing.T) {
	var commands []client.GatewayCommand
	attempts := map[int64]int{}
	for i := int64(1); i <= 100; i++ {
		commands = append(commands, cmdWith(i, "bogus", `{}`))
		attempts[i] = maxApplyAttempts - 1
	}
	plan := planBatch(commands, func(client.GatewayCommand) error { return errors.New("unknown kind") }, attempts)
	if len(plan.Nacks) != 100 || plan.Cursor != 100 {
		t.Fatalf("nacks=%d cursor=%d, want 100 dead letters and the cursor past them", len(plan.Nacks), plan.Cursor)
	}
}

func TestPlanBatchCursorStopsAtFailedCommand(t *testing.T) {
	attempts := map[int64]int{2: 1}
	commands := []client.GatewayCommand{
		{ID: 1, Kind: "peer_add"}, {ID: 2, Kind: "firewall_apply"}, {ID: 3, Kind: "peer_remove"},
	}
	plan := planBatch(commands, func(cmd client.GatewayCommand) error {
		if cmd.ID == 2 {
			return errors.New("still failing")
		}
		return nil
	}, attempts)
	if fmt.Sprint(plan.Acks) != "[1 3]" {
		t.Fatalf("acked IDs = %v, want [1 3]", plan.Acks)
	}
	if plan.Cursor != 1 {
		t.Fatalf("cursor = %d, want 1 (failed command 2 must keep it there)", plan.Cursor)
	}
}

func TestFirewallPayloadVersionRequired(t *testing.T) {
	if _, err := (firewallPayload{IP: "10.43.0.2"}).clientPolicy(); err == nil {
		t.Fatal("a payload without v:2 (an older control plane) must be refused, not enforced")
	}
	cp, err := (firewallPayload{IP: "10.43.0.2", PublicKey: "k", Version: firewallPayloadVersion}).clientPolicy()
	if err != nil || cp.Owner != "k" || cp.IP.String() != "10.43.0.2" {
		t.Fatalf("clientPolicy = %+v, %v", cp, err)
	}
}

func TestDesiredStateConvertsPeersAndPolicies(t *testing.T) {
	st := client.GatewayState{
		Peers: []client.GatewayStatePeer{{PeerID: "row-1", PublicKey: "k1", AssignedIP: "10.43.0.2", AllowedIPs: []string{"10.43.0.2/32"}}},
		Firewall: []client.GatewayStateFirewall{{IP: "10.43.0.2", PublicKey: "k1", Version: 2,
			Grants: json.RawMessage(`[{"priority":10,"destinations":["10.10.0.0/16"],"ports":[443],"protocols":["tcp"]}]`),
			Denies: json.RawMessage(`[]`)}},
	}
	peers, policies, err := desiredState(st)
	if err != nil || len(peers) != 1 || len(policies) != 1 {
		t.Fatalf("desiredState = %v %v %v", peers, policies, err)
	}
	if peers[0].ID != "row-1" {
		t.Fatalf("peer ID = %q, want server row ID", peers[0].ID)
	}
	if policies[0].Owner != "k1" || len(policies[0].Grants) != 1 || policies[0].Grants[0].Ports[0] != 443 {
		t.Fatalf("policy = %+v", policies[0])
	}
	st.Firewall[0].Version = 1
	if _, _, err := desiredState(st); err == nil {
		t.Fatal("state with an unsupported firewall version must be refused")
	}
}

func TestRemovePeerWithoutServerIDDoesNotRemoveTelemetryIdentity(t *testing.T) {
	m := peer.NewFakeManager()
	key := "pub"
	if err := m.AddPeer(context.Background(), peer.Peer{ID: "new-row", PublicKey: key}); err != nil {
		t.Fatal(err)
	}
	cmd := client.GatewayCommand{Kind: "peer_remove", Payload: json.RawMessage(`{"public_key":"pub","peer_id":"old-row"}`)}
	if err := apply(context.Background(), cmd, m, peer.NewNoopFirewall()); err != nil {
		t.Fatal(err)
	}
	got := m.Peers()
	if len(got) != 1 || got[0].ID != "new-row" {
		t.Fatalf("stale remove changed current peer identity: %+v", got)
	}
}

func TestGatewayDestinationsFromEnv(t *testing.T) {
	got, err := gatewayDestinations(" 10.29.0.0/16 , 10.57.0.0/16 ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "10.29.0.0/16" || got[1] != "10.57.0.0/16" {
		t.Fatalf("destinations = %v", got)
	}
	if got, err := gatewayDestinations(""); err != nil || len(got) != 0 {
		t.Fatalf("empty destinations = %v, err = %v", got, err)
	}
	for _, bad := range []string{"not-a-cidr", "10.29.0.0/16,bogus", "10.29.0.0/33"} {
		if _, err := gatewayDestinations(bad); err == nil {
			t.Errorf("gatewayDestinations(%q) accepted an invalid CIDR", bad)
		}
	}
}

func TestAPISStatus(t *testing.T) {
	if got := apiStatus(&client.Error{Status: 401}); got != 401 {
		t.Fatalf("apiStatus = %d, want 401", got)
	}
	if got := apiStatus(errors.New("network")); got != 0 {
		t.Fatalf("apiStatus(other) = %d, want 0", got)
	}
}

// The nack reports the tally the agent really kept (here the full limit),
// taken before the tally is cleared.
func TestNackAttemptsReportsRealTally(t *testing.T) {
	attempts := map[int64]int{}
	applyFn := func(client.GatewayCommand) error { return errors.New("bad") }
	var plan batchPlan
	for i := 0; i < maxApplyAttempts; i++ {
		plan = planBatch([]client.GatewayCommand{cmdWith(9, "bogus", `{}`)}, applyFn, attempts)
	}
	if got := nackAttempts(plan.Nacks, attempts); got != maxApplyAttempts {
		t.Fatalf("nackAttempts = %d, want %d", got, maxApplyAttempts)
	}
	if got := nackAttempts([]int64{42}, attempts); got != 0 {
		t.Fatalf("untracked command reports %d, want 0 (server keeps the legacy +1)", got)
	}
}
