// Package client is the small HTTP SDK shared by bastio and bastiogw.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Error carries the API's error code and HTTP status.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("api %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("api %d %s: %s", e.Status, e.Code, e.Message)
}

type Client struct {
	BaseURL string
	HTTP    *http.Client
	// RequireSecure rejects plain http:// base URLs unless the host is a
	// loopback address, so tokens never cross the network in clear text.
	RequireSecure bool
}

// checkSecure enforces RequireSecure for the configured base URL.
func (c *Client) checkSecure() error {
	if !c.RequireSecure {
		return nil
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("invalid API URL: %w", err)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("refusing to send credentials over %q: use an https:// API URL (BASTIO_ALLOW_INSECURE_HTTP=1 overrides for lab use)", u.Scheme+"://"+u.Host)
}

func New(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		// Never follow redirects: the bearer token / refresh token in the
		// request would be replayed to wherever the redirect points.
		HTTP: &http.Client{
			Timeout:       40 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type Identity struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	Groups      []string `json:"groups"`
}

type Tokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresIn    int       `json:"expires_in"`
	User         *Identity `json:"user"`
}

// SessionProfile describes one WireGuard interface of an authenticated
// session. A session normally has one profile per destination gateway; the
// embedded gateway is identified by an empty GatewayID / "embedded" name.
type SessionProfile struct {
	Index        int      `json:"index"`
	GatewayID    string   `json:"gateway_id"`
	GatewayName  string   `json:"gateway_name"`
	Interface    string   `json:"interface"`
	ServerPubKey string   `json:"server_public_key"`
	Endpoint     string   `json:"endpoint"`
	AssignedIP   string   `json:"assigned_ip"`
	AssignedIPv6 string   `json:"assigned_ipv6"`
	AllowedIPs   []string `json:"allowed_ips"`
	DNS          string   `json:"dns"`
	MTU          int      `json:"mtu"`
}

type SessionConfig struct {
	// Flat fields describe profile 0 and are kept for older clients.
	Interface     string   `json:"interface"`
	ServerPubKey  string   `json:"server_public_key"`
	Endpoint      string   `json:"endpoint"`
	AssignedIP    string   `json:"assigned_ip"`
	AssignedIPv6  string   `json:"assigned_ipv6"`
	AllowedIPs    []string `json:"allowed_ips"`
	DNS           string   `json:"dns"`
	MTU           int      `json:"mtu"`
	ExpiresIn     int      `json:"expires_in"`
	PolicyVersion int      `json:"policy_version"`

	// Selection is the server capability marker. Older servers omit it.
	Selection bool `json:"selection"`

	// Profiles is empty on older servers; EffectiveProfiles synthesises the
	// single profile from the flat fields in that case.
	Profiles []SessionProfile `json:"profiles,omitempty"`
}

// GatewayOption is one selectable gateway returned by GET /sessions/gateways.
// Covered lists the parts of the user's policy this gateway would carry.
type GatewayOption struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Region       string   `json:"region"`
	Status       string   `json:"status"`
	AutoConnect  bool     `json:"auto_connect"`
	Destinations []string `json:"destinations"`
	Covered      []string `json:"covered"`
}

// GatewaysResponse is the capability-aware gateway list for a client.
type GatewaysResponse struct {
	Gateways  []GatewayOption `json:"gateways"`
	Selection bool            `json:"selection"`
}

// EffectiveProfiles returns the profiles supplied by the server, or a single
// profile built from the flat fields when talking to an older server. The
// returned slice is a copy so callers may safely normalise interface names.
func (s *SessionConfig) EffectiveProfiles() []SessionProfile {
	if len(s.Profiles) > 0 {
		out := make([]SessionProfile, len(s.Profiles))
		for i, p := range s.Profiles {
			out[i] = p
			out[i].AllowedIPs = append([]string(nil), p.AllowedIPs...)
		}
		return out
	}
	return []SessionProfile{{
		Index:        0,
		GatewayID:    "",
		GatewayName:  "embedded",
		Interface:    s.Interface,
		ServerPubKey: s.ServerPubKey,
		Endpoint:     s.Endpoint,
		AssignedIP:   s.AssignedIP,
		AssignedIPv6: s.AssignedIPv6,
		AllowedIPs:   append([]string(nil), s.AllowedIPs...),
		DNS:          s.DNS,
		MTU:          s.MTU,
	}}
}

func (c *Client) do(ctx context.Context, method, path string, token string, body, out any) error {
	if err := c.checkSecure(); err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// No device/posture headers are sent: the server derives device posture
	// solely from the trusted IdP identity and ignores client assertions.
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &Error{Status: resp.StatusCode, Code: "redirect", Message: "server redirected; redirects are not followed (check the API URL scheme/host)"}
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = "http_error"
		}
		return &Error{Status: resp.StatusCode, Code: e.Error, Message: e.ErrorDescription}
	}
	if out == nil || len(raw) == 0 || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// LoginURL is the browser URL that starts the OAuth login. The CLI opens it
// (or prints it) and then redeems the one-time code at Login.
func (c *Client) LoginURL(loginContext string) string {
	if loginContext == "" {
		loginContext = "cli"
	}
	return c.BaseURL + "/auth/google/start?context=" + url.QueryEscape(loginContext)
}

// Login redeems a one-time code from the browser callback for a Bastio
// session. The code is single use and expires after five minutes.
func (c *Client) Login(ctx context.Context, code string) (*Tokens, error) {
	var out Tokens
	err := c.do(ctx, http.MethodPost, "/auth/login", "", map[string]any{"code": code}, &out)
	return &out, err
}

func (c *Client) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	var out Tokens
	err := c.do(ctx, http.MethodPost, "/token", "", map[string]any{
		"grant_type": "refresh_token", "refresh_token": refreshToken,
	}, &out)
	return &out, err
}

func (c *Client) Connect(ctx context.Context, accessToken, publicKey string) (*SessionConfig, error) {
	return c.ConnectWithGateways(ctx, accessToken, publicKey, nil)
}

// ConnectWithGateways opens a session with an explicit gateway selection.
// An empty selection asks the server to use its auto_connect gateways.
func (c *Client) ConnectWithGateways(ctx context.Context, accessToken, publicKey string, gateways []string) (*SessionConfig, error) {
	var out SessionConfig
	body := map[string]any{"public_key": publicKey}
	if len(gateways) > 0 {
		// Send the selection explicitly (including duplicate-free names) so
		// the server can reject an unknown or out-of-policy gateway instead
		// of silently falling back.
		body["gateways"] = gateways
	}
	err := c.do(ctx, http.MethodPost, "/sessions", accessToken, body, &out)
	return &out, err
}

// Gateways lists the gateways this user may use for the current policy.
func (c *Client) Gateways(ctx context.Context, accessToken string) (*GatewaysResponse, error) {
	var out GatewaysResponse
	err := c.do(ctx, http.MethodGet, "/sessions/gateways", accessToken, nil, &out)
	return &out, err
}

// Logout invalidates the internal token without disconnecting a session.
func (c *Client) Logout(ctx context.Context, accessToken string) error {
	return c.do(ctx, http.MethodPost, "/logout", accessToken, map[string]any{}, nil)
}

func (c *Client) Current(ctx context.Context, accessToken string) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodGet, "/sessions/current", accessToken, nil, &out)
	return out, err
}

func (c *Client) Disconnect(ctx context.Context, accessToken, publicKey, ip string) error {
	return c.disconnect(ctx, accessToken, publicKey, ip, false)
}

// DisconnectKeepSession removes this session's peers/leases from the server
// without revoking its access token. `bastio connect` uses it to replace an
// existing tunnel and continue with the same login; a normal disconnect keeps
// the original revoke semantics.
func (c *Client) DisconnectKeepSession(ctx context.Context, accessToken, publicKey, ip string) error {
	return c.disconnect(ctx, accessToken, publicKey, ip, true)
}

func (c *Client) disconnect(ctx context.Context, accessToken, publicKey, ip string, keepSession bool) error {
	body := map[string]any{"public_key": publicKey, "assigned_ip": ip}
	if keepSession {
		body["keep_session"] = true
	}
	return c.do(ctx, http.MethodDelete, "/sessions/current", accessToken, body, nil)
}

func (c *Client) Policy(ctx context.Context, accessToken, dest string, port int, proto string) (map[string]any, error) {
	q := url.Values{}
	if dest != "" {
		q.Set("dest", dest)
	}
	if port > 0 {
		q.Set("port", strconv.Itoa(port))
	}
	if proto != "" {
		q.Set("proto", proto)
	}
	path := "/policy"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out map[string]any
	err := c.do(ctx, http.MethodGet, path, accessToken, nil, &out)
	return out, err
}

// GatewayCommand is a control-plane instruction fetched by a gateway agent.
type GatewayCommand struct {
	ID      int64           `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

const MaxGatewayTelemetryPeers = 256

// GatewayPeerTelemetry is a counter sample keyed only by the control-plane
// peer-row ID. Endpoint addresses are excluded to avoid exposing client network
// locations to telemetry consumers.
type GatewayPeerTelemetry struct {
	PeerID            string    `json:"peer_id"`
	ReceiveBytes      int64     `json:"rx_bytes"`
	TransmitBytes     int64     `json:"tx_bytes"`
	LastHandshakeTime time.Time `json:"last_handshake_at,omitempty"`
}

// GatewayTelemetry is a bounded point-in-time report from one authenticated
// gateway. Older control planes remain unaffected until agents invoke the
// report endpoint introduced with this contract.
type GatewayTelemetry struct {
	ProtocolVersion int                    `json:"v"`
	Peers           []GatewayPeerTelemetry `json:"peers"`
}

func (c *Client) GatewayRegister(ctx context.Context, token string, body any, out any) error {
	return c.do(ctx, http.MethodPost, "/gateway/register", token, body, out)
}

func (c *Client) GatewayHeartbeat(ctx context.Context, token string) error {
	return c.do(ctx, http.MethodPost, "/gateway/heartbeat", token, map[string]any{}, nil)
}

func (c *Client) GatewayReportTelemetry(ctx context.Context, token string, report GatewayTelemetry) error {
	if len(report.Peers) > MaxGatewayTelemetryPeers {
		return fmt.Errorf("gateway telemetry has %d peers; maximum is %d", len(report.Peers), MaxGatewayTelemetryPeers)
	}
	for _, sample := range report.Peers {
		if sample.PeerID == "" || len(sample.PeerID) > 64 || sample.ReceiveBytes < 0 || sample.TransmitBytes < 0 {
			return fmt.Errorf("invalid gateway telemetry sample")
		}
	}
	if report.ProtocolVersion != 1 {
		return fmt.Errorf("unsupported gateway telemetry version %d", report.ProtocolVersion)
	}
	return c.do(ctx, http.MethodPost, "/gateway/telemetry", token, report, nil)
}

// GatewayReportTelemetryBatch sends one bounded telemetry batch.
func (c *Client) GatewayReportTelemetryBatch(ctx context.Context, token string, report GatewayTelemetry) error {
	return c.GatewayReportTelemetry(ctx, token, report)
}

func (c *Client) GatewayCommands(ctx context.Context, token string, since int64) ([]GatewayCommand, error) {
	var out []GatewayCommand
	err := c.do(ctx, http.MethodGet, "/gateway/commands?since="+strconv.FormatInt(since, 10), token, nil, &out)
	return out, err
}

// GatewayNack dead-letters commands the agent gave up on. attempts is how many
// times the agent tried to apply them (sent only when > 0, so the request is
// still understood by older control planes that ignore unknown fields).
func (c *Client) GatewayNack(ctx context.Context, token string, ids []int64, reason string, attempts int) error {
	body := map[string]any{"ids": ids, "reason": reason}
	if attempts > 0 {
		body["attempts"] = attempts
	}
	return c.do(ctx, http.MethodPost, "/gateway/commands/nack", token, body, nil)
}

func (c *Client) GatewayAck(ctx context.Context, token string, ids []int64) error {
	return c.do(ctx, http.MethodPost, "/gateway/commands/ack", token, map[string]any{"ids": ids}, nil)
}

// GatewayStatePeer is one WireGuard peer a gateway must carry.
type GatewayStatePeer struct {
	PeerID     string   `json:"peer_id,omitempty"`
	PublicKey  string   `json:"public_key"`
	AssignedIP string   `json:"assigned_ip"`
	AllowedIPs []string `json:"allowed_ips"`
}

// GatewayStateFirewall is the desired per-client firewall policy. Grants and
// Denies are the policy.Grant lists of a firewall_apply command, kept raw so
// this SDK does not depend on the policy package.
type GatewayStateFirewall struct {
	IP        string          `json:"ip"`
	PublicKey string          `json:"public_key"`
	Grants    json.RawMessage `json:"grants"`
	Denies    json.RawMessage `json:"denies"`
	Version   int             `json:"v"`
}

// GatewayState is the full desired state of one gateway (GET /gateway/state).
type GatewayState struct {
	Peers    []GatewayStatePeer     `json:"peers"`
	Firewall []GatewayStateFirewall `json:"firewall"`
}

// GatewayState fetches the gateway's desired peers and firewall policies so an
// agent can resync after a restart instead of trusting only undelivered
// commands.
func (c *Client) GatewayState(ctx context.Context, token string) (GatewayState, error) {
	var out GatewayState
	err := c.do(ctx, http.MethodGet, "/gateway/state", token, nil, &out)
	return out, err
}
