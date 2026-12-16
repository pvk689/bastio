// bastiogw is the gateway agent: it registers with the control plane and applies
// queued peer/firewall commands on its local WireGuard interface.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/pkg/client"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// gatewayDestinations parses BASTIO_GW_DESTINATIONS (comma-separated CIDRs) into
// the list sent at registration. Invalid entries abort startup instead of
// registering a gateway that silently claims nothing.
func gatewayDestinations(value string) ([]string, error) {
	out := []string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(part); err != nil {
			return nil, fmt.Errorf("invalid destination CIDR %q: %w", part, err)
		}
		out = append(out, part)
	}
	return out, nil
}

const (
	maxApplyAttempts   = 5
	maxRecoverAttempts = 3
	telemetryInterval  = 30 * time.Second
	telemetryTimeout   = 3 * time.Second
	maxTelemetryPeers  = 65536 // larger installations are collected over rotating passes
)

// apiStatus extracts the HTTP status from the shared client's error type.
func apiStatus(err error) int {
	var apiErr *client.Error
	if errors.As(err, &apiErr) {
		return apiErr.Status
	}
	return 0
}

// fatalRegister turns a duplicate-name response into an actionable message
// instead of an opaque error followed by a crash loop.
func fatalRegister(err error, name string) {
	var apiErr *client.Error
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		log.Fatalf("register gateway %q: name is already registered with another token "+
			"(choose a unique BASTIO_GW_NAME, remove the old gateway, or ask an admin to arm a rebind: "+
			"POST /admin/gateways/{id}/rebind; the public key must match the registered one): %v", name, err)
	}
	log.Fatalf("register gateway %q: %v", name, err)
}

// batchPlan is the outcome of one pass over a polled batch.
type batchPlan struct {
	// Acks are applied commands. Nacks are commands given up on after
	// maxApplyAttempts failures (dead letter): the control plane stops
	// delivering them, so poison commands cannot fill the poll window and
	// starve every later command (including the peer_remove that revokes
	// access). Cursor is the "delivered up to here" watermark.
	Acks, Nacks []int64
	Cursor      int64
}

// commandTarget identifies the object a command changes: the peer (by key)
// for peer_add/peer_remove, the client address for firewall_apply/remove. An
// empty target never serialises anything.
func commandTarget(cmd client.GatewayCommand) string {
	var p struct {
		PublicKey string `json:"public_key"`
		IP        string `json:"ip"`
	}
	if json.Unmarshal(cmd.Payload, &p) != nil {
		return ""
	}
	switch cmd.Kind {
	case "peer_add", "peer_remove":
		if p.PublicKey != "" {
			return "peer:" + p.PublicKey
		}
	case "firewall_apply", "firewall_remove":
		if p.IP != "" {
			return "fw:" + p.IP
		}
	}
	return ""
}

// planBatch applies commands in ID order.
//
// A failed command is never acked and never advances the poll cursor, so it
// is retried on the next poll. Two ordering rules keep a retry from undoing
// newer intent:
//
//   - Once a command for a target (a peer key, a client address) fails, every
//     LATER command in the batch for the same target is held, neither applied
//     nor counted as a failure: applying a newer peer_remove / firewall_apply
//     and then retrying the older failed one would bring back a revoked peer
//     or a wider policy.
//   - After maxApplyAttempts failures the command is dead-lettered (Nack) and
//     stops holding its target.
//
// The cursor is a single "delivered up to here" watermark: advancing it past a
// failed command would make that command invisible to `id > cursor` forever,
// so only a contiguous run of resolved (acked or dead-lettered) commands from
// the start of the batch moves it.
func planBatch(commands []client.GatewayCommand, applyFn func(client.GatewayCommand) error,
	attempts map[int64]int) batchPlan {
	var plan batchPlan
	held := map[string]bool{}
	blocked := false
	resolve := func(id int64) {
		if !blocked && id > plan.Cursor {
			plan.Cursor = id
		}
	}
	for _, cmd := range commands {
		target := commandTarget(cmd)
		if target != "" && held[target] {
			blocked = true
			continue
		}
		if attempts[cmd.ID] >= maxApplyAttempts {
			// Already gave up but the nack did not reach the control plane.
			plan.Nacks = append(plan.Nacks, cmd.ID)
			resolve(cmd.ID)
			continue
		}
		if err := applyFn(cmd); err != nil {
			attempts[cmd.ID]++
			if attempts[cmd.ID] >= maxApplyAttempts {
				log.Printf("command %d (%s): %v; giving up after %d attempts (dead letter)",
					cmd.ID, cmd.Kind, err, maxApplyAttempts)
				plan.Nacks = append(plan.Nacks, cmd.ID)
				resolve(cmd.ID)
				continue
			}
			log.Printf("command %d (%s): %v (attempt %d/%d, will retry)",
				cmd.ID, cmd.Kind, err, attempts[cmd.ID], maxApplyAttempts)
			if target != "" {
				held[target] = true
			}
			blocked = true
			continue
		}
		delete(attempts, cmd.ID)
		plan.Acks = append(plan.Acks, cmd.ID)
		resolve(cmd.ID)
	}
	return plan
}

// nackAttempts is the attempt count reported with a nack: the tally the agent
// really kept for the dead-lettered commands (the largest one, since a nack
// carries a single number). It is always the full tally at nack time; 0 only if
// nothing was tracked.
func nackAttempts(ids []int64, attempts map[int64]int) int {
	n := 0
	for _, id := range ids {
		if attempts[id] > n {
			n = attempts[id]
		}
	}
	return n
}

// gatewayDeviceConfig makes the WireGuard interface use the same private key
// that was registered with the control plane. Without this, Manager creates
// its own key and clients encrypt handshakes to the registered public key that
// nobody holds, so the tunnel never comes up.
func gatewayDeviceConfig(key wgtypes.Key, endpoint string) (wgtypes.Config, error) {
	_, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("gateway endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return wgtypes.Config{}, fmt.Errorf("gateway endpoint %q: invalid port %q", endpoint, portText)
	}
	return wgtypes.Config{PrivateKey: &key, ListenPort: &port}, nil
}

func loadKey(path string) (wgtypes.Key, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return wgtypes.Key{}, err
		}
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return wgtypes.Key{}, err
		}
		return key, os.WriteFile(path, []byte(key.String()+"\n"), 0600)
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(string(b)))
	if err != nil {
		return wgtypes.Key{}, err
	}
	return key, os.Chmod(path, 0600)
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	endpoint := env("BASTIO_GW_ENDPOINT", env("BASTIO_GW_NAME", "gateway")+":51820")
	if hostname, err := os.Hostname(); err == nil && os.Getenv("BASTIO_GW_NAME") == "" {
		endpoint = hostname + ":51820"
	}
	controlURL := env("BASTIO_GW_CONTROL_URL", "http://localhost:8080")
	keyPath := env("BASTIO_GW_KEY_FILE", "gateway.key")
	tokenPath := env("BASTIO_GW_TOKEN_FILE", strings.TrimSuffix(keyPath, filepath.Ext(keyPath))+".token")
	// Keep the bootstrap token in memory as a fallback: a stored identity
	// token can be stale after DB loss, rotation or manual cleanup.
	bootstrap := env("BASTIO_GW_TOKEN", "")
	token := bootstrap
	if b, err := os.ReadFile(tokenPath); err == nil {
		if stored := strings.TrimSpace(string(b)); stored != "" {
			token = stored
		}
	} else if !os.IsNotExist(err) {
		log.Fatalf("read gateway token: %v", err)
	}
	if token == "" {
		log.Fatal("BASTIO_GW_TOKEN is required on first registration")
	}
	name := env("BASTIO_GW_NAME", "gateway")
	if os.Getenv("BASTIO_GW_NAME") == "" {
		if hostname, err := os.Hostname(); err == nil {
			name = hostname
		}
	}
	dry := env("BASTIO_GW_DRY_RUN", "") == "1"

	key, err := loadKey(keyPath)
	if err != nil {
		log.Fatalf("server key: %v", err)
	}

	iface := env("BASTIO_GW_INTERFACE", "wg0")
	var manager peer.Manager
	var firewall peer.Firewall
	if dry {
		manager = peer.NewFakeManager()
		firewall = peer.NewNoopFirewall()
		log.Printf("gateway dry-run: using fake manager and noop firewall")
	} else {
		manager, err = peer.NewWgctrlManager(iface)
		if err != nil {
			log.Fatalf("wireguard manager: %v", err)
		}
		firewall = peer.NewNftablesFirewall(iface, true)
		devCfg, err := gatewayDeviceConfig(key, endpoint)
		if err != nil {
			log.Fatalf("gateway device config: %v", err)
		}
		wc, err := wgctrl.New()
		if err != nil {
			log.Fatalf("wireguard netlink client: %v", err)
		}
		if err := wc.ConfigureDevice(iface, devCfg); err != nil {
			log.Fatalf("configure %s with registered key: %v", iface, err)
		}
		_ = wc.Close()
	}
	defer manager.Close()

	destinations, err := gatewayDestinations(env("BASTIO_GW_DESTINATIONS", ""))
	if err != nil {
		log.Fatalf("BASTIO_GW_DESTINATIONS: %v", err)
	}

	c := client.New(controlURL)
	register := map[string]any{
		"name": name, "region": env("BASTIO_GW_REGION", "default"),
		"endpoint": endpoint, "public_key": key.PublicKey().String(),
		"subnet":       env("BASTIO_GW_SUBNET", "10.42.0.0/24"),
		"interface":    iface,
		"destinations": destinations,
	}
	// registerWith registers with the given token and persists any identity
	// token minted from the bootstrap token.
	registerWith := func(tok string) (string, error) {
		var registered struct {
			ID    string `json:"ID"`
			Name  string `json:"Name"`
			Token string `json:"token"`
		}
		if err := c.GatewayRegister(ctx, tok, register, &registered); err != nil {
			return "", err
		}
		if registered.Token != "" && registered.Token != tok {
			if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
				log.Fatalf("gateway token dir: %v", err)
			}
			if err := os.WriteFile(tokenPath, []byte(registered.Token+"\n"), 0600); err != nil {
				log.Fatalf("save gateway token: %v", err)
			}
			_ = os.Chmod(tokenPath, 0600)
			tok = registered.Token
			log.Printf("saved identity token for gateway %q", registered.Name)
		}
		log.Printf("registered gateway %q (%s), public key %s",
			registered.Name, endpoint, key.PublicKey().String())
		return tok, nil
	}

	newToken, err := registerWith(token)
	if err != nil && bootstrap != "" && token != bootstrap && apiStatus(err) == http.StatusUnauthorized {
		log.Printf("stored identity token rejected (401); retrying with bootstrap token")
		_ = os.Remove(tokenPath)
		token = bootstrap
		newToken, err = registerWith(token)
	}
	if err != nil {
		fatalRegister(err, name)
	}
	token = newToken

	var since int64
	attempts := map[int64]int{}
	recoveries := 0
	// needSync forces a full state resync (GET /gateway/state) before any
	// command is applied: on start the WireGuard peers survive in the kernel
	// but the firewall's client list is empty, so the first command would
	// otherwise build a ruleset that only knows the newest client.
	needSync := true
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	lastTelemetry := time.Now()
	telemetryInFlight := make(chan struct{}, 1)
	wait := func() bool {
		select {
		case <-ctx.Done():
			log.Printf("gateway shutting down")
			return false
		case <-ticker.C:
			if time.Since(lastTelemetry) >= telemetryInterval && len(telemetryInFlight) == 0 {
				telemetryInFlight <- struct{}{}
				reportToken := token
				go func() {
					defer func() { <-telemetryInFlight }()
					reportGatewayTelemetryBounded(ctx, c, reportToken, manager)
				}()
				lastTelemetry = time.Now()
			}
			return true
		}
	}
	for {
		unauthorized := false
		if err := c.GatewayHeartbeat(ctx, token); err != nil {
			if apiStatus(err) == http.StatusUnauthorized {
				unauthorized = true
			} else {
				log.Printf("heartbeat: %v", err)
			}
		}
		if needSync && !unauthorized {
			if err := syncGatewayState(ctx, c, token, manager, firewall); err != nil {
				if apiStatus(err) == http.StatusUnauthorized {
					unauthorized = true
				} else {
					// Do not apply commands on top of an unsynced data plane.
					log.Printf("state sync: %v (retrying; commands are held)", err)
					if !wait() {
						return
					}
					continue
				}
			} else {
				needSync = false
			}
		}
		commands, err := c.GatewayCommands(ctx, token, since)
		if err != nil {
			if apiStatus(err) == http.StatusUnauthorized {
				unauthorized = true
			} else {
				log.Printf("fetch commands: %v", err)
			}
			commands = nil
		}
		if unauthorized {
			if bootstrap == "" {
				log.Fatal("gateway token rejected and no BASTIO_GW_TOKEN bootstrap token is configured")
			}
			if recoveries >= maxRecoverAttempts {
				log.Fatalf("gateway token rejected %d times; giving up to avoid a crash loop", recoveries)
			}
			recoveries++
			log.Printf("gateway token rejected; re-registering with bootstrap token (%d/%d)",
				recoveries, maxRecoverAttempts)
			_ = os.Remove(tokenPath)
			token = bootstrap
			newToken, err := registerWith(token)
			if err != nil {
				if apiStatus(err) == http.StatusConflict {
					fatalRegister(err, name)
				}
				log.Printf("re-registration failed: %v", err)
				if !wait() {
					return
				}
				continue
			}
			token = newToken
			recoveries = 0
			since = 0
			needSync = true
			attempts = map[int64]int{}
			log.Printf("re-registered gateway; resuming command poll from the beginning")
			if !wait() {
				return
			}
			continue
		}

		plan := planBatch(commands, func(cmd client.GatewayCommand) error {
			return apply(ctx, cmd, manager, firewall)
		}, attempts)
		resolved := true
		if len(plan.Acks) > 0 {
			if err := c.GatewayAck(ctx, token, plan.Acks); err != nil {
				// Leave the cursor alone: the commands stay undelivered and
				// will be fetched and re-applied on the next poll.
				log.Printf("ack: %v", err)
				resolved = false
			}
		}
		if len(plan.Nacks) > 0 {
			if err := c.GatewayNack(ctx, token, plan.Nacks, "gave up after repeated apply failures",
				nackAttempts(plan.Nacks, attempts)); err != nil {
				// Keep the attempt tally at the limit so the next poll nacks
				// again instead of applying them another five times.
				log.Printf("nack: %v", err)
				resolved = false
			} else {
				for _, id := range plan.Nacks {
					delete(attempts, id)
				}
			}
		}
		if resolved && plan.Cursor > since {
			since = plan.Cursor
		}
		if !wait() {
			return
		}
	}
}

func apply(ctx context.Context, cmd client.GatewayCommand, manager peer.Manager, firewall peer.Firewall) error {
	switch cmd.Kind {
	case "peer_add":
		var p storePeerAdd
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return err
		}
		if net.ParseIP(p.AssignedIP) == nil {
			return fmt.Errorf("invalid assigned IP %q", p.AssignedIP)
		}
		return manager.AddPeer(ctx, peer.Peer{
			ID: p.PeerID, PublicKey: p.PublicKey, AssignedIP: net.ParseIP(p.AssignedIP), AllowedIPs: p.AllowedIPs,
		})
	case "peer_remove":
		var p struct {
			PeerID    string `json:"peer_id"`
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return err
		}
		if remover, ok := manager.(peer.IdentifiedPeerRemover); ok {
			return remover.RemovePeerByID(ctx, p.PublicKey, p.PeerID)
		}
		// Older manager implementations remove by key; preserve compatibility
		// for valid legacy commands that predate peer row IDs.
		return manager.RemovePeer(ctx, p.PublicKey)
	case "firewall_apply":
		var p firewallPayload
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return err
		}
		cp, err := p.clientPolicy()
		if err != nil {
			return err
		}
		return firewall.ApplyClient(ctx, cp)
	case "firewall_remove":
		var p struct {
			IP        string `json:"ip"`
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return err
		}
		ip := net.ParseIP(p.IP)
		if ip == nil {
			return fmt.Errorf("invalid firewall IP %q", p.IP)
		}
		// A removal that names the owner key is ignored when the address has
		// been recycled to a newer client.
		return firewall.RemoveOwned(ctx, ip, p.PublicKey)
	default:
		return fmt.Errorf("unknown command kind %q", cmd.Kind)
	}
}

type storePeerAdd struct {
	PeerID     string   `json:"peer_id"`
	PublicKey  string   `json:"public_key"`
	AssignedIP string   `json:"assigned_ip"`
	AllowedIPs []string `json:"allowed_ips"`
}

// firewallPayloadVersion is the per-rule grants/denies payload revision. A
// payload without it (an older control plane) is refused rather than
// enforced: the old flat destinations x ports x protocols form over-grants.
const firewallPayloadVersion = 2

// firewallPayload is the body of firewall_apply and of the state endpoint's
// firewall entries.
type firewallPayload struct {
	IP        string         `json:"ip"`
	PublicKey string         `json:"public_key"`
	Grants    []policy.Grant `json:"grants"`
	Denies    []policy.Grant `json:"denies"`
	Version   int            `json:"v"`
}

func (p firewallPayload) clientPolicy() (peer.ClientPolicy, error) {
	if p.Version != firewallPayloadVersion {
		return peer.ClientPolicy{}, fmt.Errorf(
			"firewall payload version %d not supported (want %d): upgrade the control plane or this agent",
			p.Version, firewallPayloadVersion)
	}
	ip := net.ParseIP(p.IP)
	if ip == nil {
		return peer.ClientPolicy{}, fmt.Errorf("invalid firewall IP %q", p.IP)
	}
	return peer.ClientPolicy{IP: ip, Owner: p.PublicKey, Grants: p.Grants, Denies: p.Denies}, nil
}

// desiredState converts the control plane's state response into the peers and
// firewall policies this gateway must carry.
func desiredState(st client.GatewayState) ([]peer.Peer, []peer.ClientPolicy, error) {
	peers := make([]peer.Peer, 0, len(st.Peers))
	for _, p := range st.Peers {
		ip := net.ParseIP(p.AssignedIP)
		if ip == nil {
			return nil, nil, fmt.Errorf("state: invalid assigned IP %q", p.AssignedIP)
		}
		peers = append(peers, peer.Peer{ID: p.PeerID, PublicKey: p.PublicKey, AssignedIP: ip, AllowedIPs: p.AllowedIPs})
	}
	policies := make([]peer.ClientPolicy, 0, len(st.Firewall))
	for _, f := range st.Firewall {
		p := firewallPayload{IP: f.IP, PublicKey: f.PublicKey, Version: f.Version}
		if len(f.Grants) > 0 {
			if err := json.Unmarshal(f.Grants, &p.Grants); err != nil {
				return nil, nil, fmt.Errorf("state: grants: %w", err)
			}
		}
		if len(f.Denies) > 0 {
			if err := json.Unmarshal(f.Denies, &p.Denies); err != nil {
				return nil, nil, fmt.Errorf("state: denies: %w", err)
			}
		}
		cp, err := p.clientPolicy()
		if err != nil {
			return nil, nil, err
		}
		policies = append(policies, cp)
	}
	return peers, policies, nil
}

func reportGatewayTelemetry(ctx context.Context, c *client.Client, token string, manager peer.Manager) {
	source, ok := manager.(peer.TelemetrySource)
	if !ok {
		return
	}
	reportGatewayTelemetryWithClient(ctx, c, token, manager, source)
}

func reportGatewayTelemetryWithClient(ctx context.Context, c gatewayTelemetryReporter, token string,
	_ peer.Manager, source peer.TelemetrySource) {
	reportCtx, cancel := context.WithTimeout(ctx, telemetryTimeout)
	defer cancel()
	for attempted := 0; attempted < maxTelemetryPeers && reportCtx.Err() == nil; {
		limit := min(client.MaxGatewayTelemetryPeers, maxTelemetryPeers-attempted)
		samples, err := source.Telemetry(reportCtx, limit)
		if err != nil || len(samples) == 0 {
			return
		}
		batch := client.GatewayTelemetry{ProtocolVersion: 1}
		for _, sample := range samples {
			if sample.PeerID == "" {
				continue
			}
			batch.Peers = append(batch.Peers, client.GatewayPeerTelemetry{PeerID: sample.PeerID,
				ReceiveBytes: sample.ReceiveBytes, TransmitBytes: sample.TransmitBytes,
				LastHandshakeTime: sample.LastHandshakeTime})
		}
		attempted += limit
		if len(batch.Peers) == 0 {
			continue
		}
		if batchClient, ok := c.(gatewayTelemetryBatchReporter); ok {
			_ = batchClient.GatewayReportTelemetryBatch(reportCtx, token, batch)
		} else {
			_ = c.GatewayReportTelemetry(reportCtx, token, batch)
		}
	}
}

type gatewayTelemetryReporter interface {
	GatewayReportTelemetry(context.Context, string, client.GatewayTelemetry) error
}

type gatewayTelemetryBatchReporter interface {
	GatewayReportTelemetryBatch(context.Context, string, client.GatewayTelemetry) error
}

func reportGatewayTelemetryBounded(ctx context.Context, c *client.Client, token string, manager peer.Manager) {
	reportCtx, cancel := context.WithTimeout(ctx, telemetryTimeout)
	defer cancel()
	reportGatewayTelemetry(reportCtx, c, token, manager)
}

// applyState makes the data plane match the desired state. The firewall is
// synced first so the default drop for the VPN interface is in place before
// the peer set is touched.
func applyState(ctx context.Context, peers []peer.Peer, policies []peer.ClientPolicy,
	manager peer.Manager, firewall peer.Firewall) error {
	if err := firewall.Sync(ctx, policies); err != nil {
		return fmt.Errorf("firewall sync: %w", err)
	}
	if syncer, ok := manager.(peer.PeerSyncer); ok {
		if err := syncer.SyncPeers(ctx, peers); err != nil {
			return fmt.Errorf("peer sync: %w", err)
		}
		return nil
	}
	for _, p := range peers {
		if err := manager.AddPeer(ctx, p); err != nil {
			return fmt.Errorf("add peer: %w", err)
		}
	}
	return nil
}

func syncGatewayState(ctx context.Context, c *client.Client, token string,
	manager peer.Manager, firewall peer.Firewall) error {
	st, err := c.GatewayState(ctx, token)
	if err != nil {
		return err
	}
	peers, policies, err := desiredState(st)
	if err != nil {
		return err
	}
	if err := applyState(ctx, peers, policies, manager, firewall); err != nil {
		return err
	}
	log.Printf("state sync: %d peer(s), %d firewall polic(ies) applied", len(peers), len(policies))
	return nil
}
