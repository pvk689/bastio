package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pvk689/bastio/internal/store"
	"github.com/redis/go-redis/v9"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	gatewayNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	gatewayRegionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	gatewayIfaceRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	gatewayHostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// validateGatewayFields checks what the control plane later copies into
// client configs (and clients into commands): the interface name, the
// endpoint and the public key of a gateway. One bad value would otherwise be
// handed to every client that is routed to this gateway.
func validateGatewayFields(name, region, endpoint, publicKey, iface string) error {
	if !gatewayNameRe.MatchString(name) {
		return errors.New("invalid gateway name")
	}
	if region != "" && !gatewayRegionRe.MatchString(region) {
		return errors.New("invalid region")
	}
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		return errors.New("endpoint must be host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("endpoint port is out of range")
	}
	if net.ParseIP(host) == nil && !gatewayHostRe.MatchString(host) {
		return errors.New("endpoint host is not a valid hostname or IP address")
	}
	if _, err := wgtypes.ParseKey(publicKey); err != nil {
		return errors.New("public_key is not a valid WireGuard key")
	}
	if iface != "" && !gatewayIfaceRe.MatchString(iface) {
		return errors.New("interface must match [A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
	}
	return nil
}

// gatewayRegistration is the register response. A bootstrap token mints a
// per-gateway identity token, returned to the agent exactly once so it can
// persist it and let several gateways share one bootstrap secret.
type gatewayRegistration struct {
	store.Gateway
	Token string `json:"token,omitempty"`
}

// subnetsOverlap reports whether two CIDRs of the same IP family share an
// address. Different families can never collide in the shared iplease keyspace.
func subnetsOverlap(a, b *net.IPNet) bool {
	if (a.IP.To4() == nil) != (b.IP.To4() == nil) {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func newGatewayToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// gatewayFromRequest authenticates a registered gateway agent. Registration
// itself is allowed with the configured bootstrap token.
func (s *Server) gatewayFromRequest(r *http.Request) (*store.Gateway, error) {
	if s.gateways == nil {
		return nil, errors.New("gateway support is disabled")
	}
	tok, err := s.bearer(r)
	if err != nil {
		return nil, err
	}
	g, err := s.gateways.VerifyToken(r.Context(), tok)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Server) gatewayRegister(w http.ResponseWriter, r *http.Request) {
	if s.gateways == nil {
		writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
		return
	}
	tok, err := s.bearer(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "missing gateway token")
		return
	}
	bootstrap := s.cfg.Gateway.BootstrapToken != "" &&
		subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.Gateway.BootstrapToken)) == 1
	if !bootstrap {
		if _, err := s.gateways.VerifyToken(r.Context(), tok); err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
			return
		}
	}
	identityToken := tok
	if bootstrap {
		identityToken, err = newGatewayToken()
		if err != nil {
			logSafeError("api token_error", err)
			writeErr(w, http.StatusInternalServerError, "token_error", "token operation failed")
			return
		}
	}
	var req struct {
		Name         string   `json:"name"`
		Region       string   `json:"region"`
		Endpoint     string   `json:"endpoint"`
		PublicKey    string   `json:"public_key"`
		Subnet       string   `json:"subnet"`
		Interface    string   `json:"interface"`
		Destinations []string `json:"destinations"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" || req.Endpoint == "" || req.PublicKey == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name, endpoint and public_key are required")
		return
	}
	if req.Destinations == nil {
		// gateways.destinations is NOT NULL: an agent that declares nothing
		// (older agents always sent an empty list) must not hit a constraint error.
		req.Destinations = []string{}
	}
	if err := validateGatewayFields(req.Name, req.Region, req.Endpoint, req.PublicKey, req.Interface); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	// Destinations are CIDRs the gateway can reach. One bad entry must not
	// create a partially registered gateway whose peers would be routed to an
	// undeclared network.
	for _, cidr := range req.Destinations {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request",
				"invalid destination CIDR "+cidr)
			return
		}
	}
	if req.Region == "" {
		req.Region = s.cfg.Gateway.Region
	}
	if req.Subnet == "" {
		req.Subnet = s.cfg.WireGuard.Subnet
	}
	// A gateway subnet is a lease pool, not a destination. All pools share one
	// global `iplease:` keyspace, so a pool that overlaps the server subnet or
	// another gateway hands the same address to two peers. Re-registration by
	// identity token keeps the stored subnet (the store ignores this field), so
	// only a fresh/bootstrap registration is checked; a name rebind likewise
	// keeps the stored fields and must stay usable for recovery.
	if bootstrap {
		existing, err := s.gateways.List(r.Context())
		if err != nil {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusBadGateway, "store_error", "could not load gateways")
			return
		}
		rebinding := false
		for _, g := range existing {
			if g.Name == req.Name {
				rebinding = true
				break
			}
		}
		if !rebinding {
			_, pool, err := net.ParseCIDR(req.Subnet)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_request",
					"invalid subnet CIDR "+req.Subnet)
				return
			}
			if _, serverPool, err := net.ParseCIDR(s.cfg.WireGuard.Subnet); err == nil &&
				subnetsOverlap(pool, serverPool) {
				writeErr(w, http.StatusConflict, "subnet_overlap",
					"gateway subnet overlaps the server subnet")
				return
			}
			for _, g := range existing {
				if g.Subnet == "" {
					continue
				}
				_, other, err := net.ParseCIDR(g.Subnet)
				if err == nil && subnetsOverlap(pool, other) {
					writeErr(w, http.StatusConflict, "subnet_overlap",
						"gateway subnet overlaps "+g.Name)
					return
				}
			}
		}
	}
	if req.Interface == "" {
		req.Interface = s.cfg.WireGuard.Interface
	}
	g, err := s.gateways.Register(r.Context(), identityToken, store.Gateway{
		Name: req.Name, Region: req.Region, Endpoint: req.Endpoint,
		PublicKey: req.PublicKey, Subnet: req.Subnet, Interface: req.Interface,
		Destinations: req.Destinations,
	}, bootstrap, s.cfg.Gateway.StaleAfter)
	if errors.Is(err, store.ErrGatewayNameConflict) || store.IsGatewayNameConflict(err) {
		writeErr(w, http.StatusConflict, "gateway_name_conflict",
			"gateway name "+req.Name+" is already registered with another token; "+
				"an admin must arm a rebind (POST /admin/gateways/{id}/rebind) or the gateway must be stale")
		return
	}
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not register gateway")
		return
	}
	resp := gatewayRegistration{Gateway: g}
	if bootstrap {
		resp.Token = identityToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) gatewayHeartbeat(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	if err := s.gateways.Heartbeat(r.Context(), g.ID); err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not update gateway heartbeat")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type telemetryRequest struct {
	Version int `json:"v"`
	Peers   []struct {
		PeerID    string     `json:"peer_id"`
		RX        int64      `json:"rx_bytes"`
		TX        int64      `json:"tx_bytes"`
		Handshake *time.Time `json:"last_handshake_at"`
	} `json:"peers"`
}

func (s *Server) gatewayTelemetry(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req telemetryRequest
	if err := decodeLimit(r, &req, 64<<10); err != nil || req.Version != 1 || len(req.Peers) > 256 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid or oversized telemetry batch")
		return
	}
	owners, ok := s.store.(telemetryOwnershipStore)
	if !ok || s.rdb == nil {
		writeErr(w, http.StatusServiceUnavailable, "telemetry_unavailable", "telemetry storage unavailable")
		return
	}
	ids := make([]string, 0, len(req.Peers))
	seen := map[string]bool{}
	for _, p := range req.Peers {
		if !validUUID(p.PeerID) || p.RX < 0 || p.TX < 0 || seen[p.PeerID] {
			writeErr(w, http.StatusBadRequest, "invalid_request", "invalid telemetry sample")
			return
		}
		seen[p.PeerID] = true
		ids = append(ids, p.PeerID)
	}
	owned, err := owners.PeerTelemetryOwners(r.Context(), g.ID, ids)
	if err != nil {
		logSafeError("api telemetry ownership", err)
		writeErr(w, http.StatusServiceUnavailable, "telemetry_unavailable", "telemetry storage unavailable")
		return
	}
	pipe := s.rdb.Pipeline()
	for _, p := range req.Peers {
		o, ok := owned[p.PeerID]
		if !ok || !o.Active {
			continue
		}
		v := store.PeerTelemetry{RXBytes: p.RX, TXBytes: p.TX, LastHandshakeAt: p.Handshake, ObservedAt: time.Now().UTC()}
		b, _ := json.Marshal(v)
		pipe.Set(r.Context(), "bastio:telemetry:"+g.ID+":"+p.PeerID, b, 90*time.Second)
	}
	if len(seen) > 0 {
		_, err = pipe.Exec(r.Context())
	}
	if err != nil {
		logSafeError("api telemetry redis", err)
		writeErr(w, http.StatusServiceUnavailable, "telemetry_unavailable", "telemetry storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) enrichSessionTelemetry(ctx context.Context, sessions []store.SessionRow) {
	ids := make([]string, 0)
	for _, session := range sessions {
		for _, p := range session.Peers {
			ids = append(ids, p.ID)
		}
	}
	values := map[string]store.PeerTelemetry{}
	if s.rdb != nil {
		pipe := s.rdb.Pipeline()
		cmds := make(map[string]*redis.StringCmd, len(ids))
		for _, session := range sessions {
			for _, p := range session.Peers {
				if p.GatewayID == "" || p.ID == "" {
					continue
				}
				key := "bastio:telemetry:" + p.GatewayID + ":" + p.ID
				cmds[p.ID] = pipe.Get(ctx, key)
			}
		}
		if len(cmds) > 0 {
			_, _ = pipe.Exec(ctx)
		}
		for id, cmd := range cmds {
			if b, err := cmd.Bytes(); err == nil {
				var v store.PeerTelemetry
				if json.Unmarshal(b, &v) == nil {
					values[id] = v
				}
			}
		}
	}
	for i := range sessions {
		for j := range sessions[i].Peers {
			if v, exists := values[sessions[i].Peers[j].ID]; exists {
				sessions[i].Peers[j].Telemetry = &v
			}
		}
	}
}

// gatewayState returns the complete desired state of the authenticated
// gateway: every live peer it must carry and the per-rule firewall policy of
// each. An agent calls it on start (and after re-registering) to resync:
// WireGuard peers survive an agent restart but its in-memory firewall client
// list does not, and the command queue only holds commands not yet delivered.
func (s *Server) gatewayState(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	peers, err := s.evaluatePeers(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load gateway state")
		return
	}
	type statePeer struct {
		PeerID     string   `json:"peer_id"`
		PublicKey  string   `json:"public_key"`
		AssignedIP string   `json:"assigned_ip"`
		AllowedIPs []string `json:"allowed_ips"`
	}
	resp := struct {
		Peers    []statePeer             `json:"peers"`
		Firewall []store.FirewallPayload `json:"firewall"`
	}{Peers: []statePeer{}, Firewall: []store.FirewallPayload{}}
	for _, ep := range peers {
		if ep.Peer.GatewayID != g.ID {
			continue
		}
		ip := parsePeerIP(ep.Peer.IP)
		if ip == nil {
			continue
		}
		resp.Peers = append(resp.Peers, statePeer{
			PeerID: ep.Peer.ID, PublicKey: ep.Peer.PublicKey, AssignedIP: ip.String(), AllowedIPs: peerAllowedIPs(ip),
		})
		resp.Firewall = append(resp.Firewall, firewallPayload(ep.Peer.IP, ep.Peer.PublicKey, ep.Client))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) gatewayCommands(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	commands, err := s.gateways.Commands(r.Context(), g.ID, since, 100)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load gateway commands")
		return
	}
	writeJSON(w, http.StatusOK, commands)
}

func (s *Server) gatewayAck(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	if err := s.gateways.Ack(r.Context(), g.ID, req.IDs); err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not acknowledge gateway commands")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// gatewayNack dead-letters commands the agent gave up on after repeated
// failures, so they stop occupying the poll window.
func (s *Server) gatewayNack(w http.ResponseWriter, r *http.Request) {
	g, err := s.gatewayFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid gateway token")
		return
	}
	var req struct {
		IDs    []int64 `json:"ids"`
		Reason string  `json:"reason"`
		// Attempts is how many times the agent tried to apply the commands.
		// Optional: older agents omit it (stored as before, +1). Out of range
		// values are rejected rather than trusted.
		Attempts int `json:"attempts"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	if req.Attempts < 0 || req.Attempts > store.MaxNackAttempts {
		writeErr(w, http.StatusBadRequest, "invalid_request", "attempts must be between 1 and 1000")
		return
	}
	if err := s.gateways.Nack(r.Context(), g.ID, req.IDs, req.Reason, req.Attempts); err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not reject gateway commands")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// rebindWindow is how long an admin-armed rebind stays valid.
const rebindWindow = 10 * time.Minute

// adminGatewayAction handles POST /admin/gateways/{id}/rebind: the operator
// allows the gateway's agent to re-register with the bootstrap token (it lost
// its identity token). Without it a rebind is refused while the gateway is
// still alive.
func (s *Server) adminGatewayAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/gateways/"), "/")
	id, action, ok := strings.Cut(rest, "/")
	if !ok || id == "" || action != "rebind" {
		writeErr(w, http.StatusNotFound, "not_found", "unknown gateway action")
		return
	}
	if s.gateways == nil {
		writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
		return
	}
	switch err := s.gateways.ArmRebind(r.Context(), id, rebindWindow); {
	case errors.Is(err, store.ErrGatewayNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "gateway not found")
	case err != nil:
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not arm gateway rebind")
	default:
		auditOK := s.adminAuditEvent(r, "gateway.rebind_armed", id, map[string]any{"minutes": int(rebindWindow.Minutes())})
		writeJSON(w, http.StatusOK, auditWarning(map[string]any{"status": "armed", "expires_in": int(rebindWindow.Seconds())}, auditOK, "gateway rebind arm"))
	}
}

func (s *Server) adminGateways(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.gateways == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	gateways, err := s.gateways.List(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load gateways")
		return
	}
	markGatewayHealth(gateways, s.cfg.Gateway.StaleAfter, time.Now())
	writeJSON(w, http.StatusOK, gateways)
}

func markGatewayHealth(gateways []store.Gateway, staleAfter time.Duration, now time.Time) {
	if staleAfter <= 0 {
		staleAfter = 2 * time.Minute
	}
	for i := range gateways {
		gateways[i].HealthStatus = gateways[i].Status
		if gateways[i].Status == "offline" {
			continue
		}
		if gateways[i].Status != "online" || gateways[i].LastSeen.IsZero() || now.Sub(gateways[i].LastSeen) > staleAfter {
			gateways[i].HealthStatus = "stale"
		}
	}
}

// adminSetGatewayAutoConnect handles PUT /admin/gateways/{id}. Only an admin
// may opt a gateway into automatic client selection; the agent cannot change
// this flag, and re-registration keeps the stored value.
func (s *Server) adminSetGatewayAutoConnect(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/gateways/"), "/")
	if id == "" || strings.Contains(id, "/") || !gatewayUUIDRe.MatchString(id) {
		writeErr(w, http.StatusNotFound, "not_found", "unknown gateway resource")
		return
	}
	if s.gateways == nil {
		writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
		return
	}
	var req struct {
		AutoConnect *bool `json:"auto_connect"`
	}
	if err := decode(r, &req); err != nil || req.AutoConnect == nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "auto_connect must be true or false")
		return
	}
	switch err := s.gateways.SetAutoConnect(r.Context(), id, *req.AutoConnect); {
	case errors.Is(err, store.ErrGatewayNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "gateway not found")
	case err != nil:
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not update gateway")
	default:
		auditOK := s.adminAuditEvent(r, "gateway.auto_connect", id, map[string]any{"auto_connect": *req.AutoConnect})
		response := map[string]any{"status": "ok", "auto_connect": *req.AutoConnect}
		if !auditOK {
			response = auditWarning(response, false, "gateway update")
		}
		writeJSON(w, http.StatusOK, response)
	}
}

var gatewayUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// adminGatewayFailedCommands handles GET /admin/gateways/{id}/failed-commands
// (read-only): the gateway's dead-lettered commands, newest first, paged with
// ?limit= (default 50, max 200) and ?before=<id>. The raw payload is never
// returned, only the target IP and peer public key.
func (s *Server) adminGatewayFailedCommands(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/gateways/"), "/")
	id, action, ok := strings.Cut(rest, "/")
	if !ok || id == "" || action != "failed-commands" {
		writeErr(w, http.StatusNotFound, "not_found", "unknown gateway resource")
		return
	}
	if !gatewayUUIDRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "gateway id must be a UUID")
		return
	}
	if s.gateways == nil {
		writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
		return
	}
	q := r.URL.Query()
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
			return
		}
		limit = min(n, 200)
	}
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "invalid_request", "before must be a non-negative integer")
			return
		}
		before = n
	}
	// Fetch one extra row to know whether another page exists.
	cmds, err := s.gateways.FailedCommands(r.Context(), id, before, limit+1)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load failed commands")
		return
	}
	more := len(cmds) > limit
	if more {
		cmds = cmds[:limit]
	}
	var next int64
	if more && len(cmds) > 0 {
		next = cmds[len(cmds)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": cmds, "has_more": more, "next_before": next})
}

// adminDeleteGateway refuses to remove a gateway that still has peers: with
// ON DELETE SET NULL the remote WireGuard peers would be abandoned with no
// cleanup command. Operators must disconnect/revoke those sessions first.
func (s *Server) adminDeleteGateway(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/admin/gateways/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "gateway id is required")
		return
	}
	if s.gateways == nil {
		writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
		return
	}
	err := s.gateways.Delete(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrGatewayHasPeers):
		writeErr(w, http.StatusConflict, "gateway_has_peers",
			"gateway still has active peers; disconnect or revoke their sessions first")
	case errors.Is(err, store.ErrGatewayNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "gateway not found")
	case err != nil:
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not delete gateway")
	default:
		auditOK := s.adminAuditEvent(r, "gateway.delete", id, nil)
		writeJSON(w, http.StatusOK, auditWarning(map[string]any{"status": "deleted"}, auditOK, "gateway deletion"))
	}
}
