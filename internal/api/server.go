// Package api exposes the HTTP control-plane API used by the CLI and admin tool.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/gateway"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
	"github.com/redis/go-redis/v9"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Authenticator is the auth surface the HTTP layer needs. Kept as an
// interface so the API can be tested without a live IdP or database.
type Authenticator interface {
	// StartLogin stores state + PKCE and returns the issuer URL to open.
	StartLogin(ctx context.Context, loginContext auth.LoginContext) (string, error)
	// FinishLogin verifies the callback and returns the one-time login code.
	FinishLogin(ctx context.Context, state, code string) (*auth.LoginResult, error)
	// Login redeems a one-time code for a Bastio session.
	Login(ctx context.Context, code string) (*auth.Tokens, error)
	// ConsumeLoginCode redeems a one-time code without creating a session;
	// /admin/login uses it to mint the admin JWT.
	ConsumeLoginCode(ctx context.Context, code string) (*auth.Identity, auth.LoginContext, error)
	Refresh(ctx context.Context, refreshToken string) (*auth.Tokens, error)
	Validate(ctx context.Context, token string) (*auth.Identity, error)
	Revoke(ctx context.Context, token string) error
}

// Store is the persistence surface used by the HTTP layer. Keeping it as an
// interface lets handlers be unit-tested without a live database.
type Store interface {
	ListRules(ctx context.Context) ([]policy.Rule, error)
	GetRule(ctx context.Context, id string) (policy.Rule, error)
	CreateRule(ctx context.Context, rule policy.Rule) (string, error)
	UpdateRule(ctx context.Context, id string, rule policy.Rule) error
	DeleteRule(ctx context.Context, id string) error
	ListUsers(ctx context.Context) ([]store.UserRow, error)
	UserStatus(ctx context.Context, id string) (string, error)
	SetUserStatus(ctx context.Context, id, status string) error
	ListGroups(ctx context.Context) ([]store.GroupRow, error)
	CreateGroup(ctx context.Context, name, source string) (string, error)
	UpdateGroup(ctx context.Context, id, name, source string) error
	DeleteGroup(ctx context.Context, id string) error
	GroupMembers(ctx context.Context, groupID string) ([]store.UserRow, error)
	SetGroupMembers(ctx context.Context, groupID string, userIDs []string) error
	Sessions(ctx context.Context, limit int) ([]store.SessionRow, error)
	SessionsByUser(ctx context.Context, userID string) ([]store.SessionRow, error)
	SessionUserStatus(ctx context.Context, sessionID string) (string, error)
	ActivePeers(ctx context.Context) ([]store.ActivePeer, error)
	RevokeSession(ctx context.Context, id string) error
	RecordAudit(ctx context.Context, actor *string, action, target string, metadata map[string]any) error
	Audit(ctx context.Context, limit int) ([]store.AuditRow, error)
	AuditByAction(ctx context.Context, action string, limit int) ([]store.AuditRow, error)
	AuditQuery(ctx context.Context, f store.AuditFilter) ([]store.AuditRow, error)
	SessionIDByTokenHash(ctx context.Context, hash string) (string, error)
	PeersBySessionID(ctx context.Context, sessionID string) ([]store.SessionPeer, error)
	InsertPeer(ctx context.Context, publicKey, ip, sessionID, gatewayID string, version int) (string, error)
	DeletePeers(ctx context.Context, sessionID string, ips []string) ([]store.SessionPeer, error)
	PeerSessionByIP(ctx context.Context, ip string) (string, error)
	SessionIDByPeerKey(ctx context.Context, publicKey string) (string, error)
	SetPeerFirewallDigest(ctx context.Context, ip, digest string) error
	// UserEmail backs the admin allowlist check on every /admin/* request.
	UserEmail(ctx context.Context, userID string) (string, error)
}

type userStatusStore interface {
	SetUserStatusAndRevokeSessions(context.Context, string, string) ([]store.SessionRow, error)
}

type dashboardStore interface {
	DashboardCounts(context.Context) (store.DashboardCounts, error)
}

type sessionPageStore interface {
	SessionsPage(context.Context, store.SessionPageFilter) (store.SessionPage, error)
}

var _ dashboardStore = (*store.PolicyStore)(nil)

func safeErrorCode(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code != "" {
		return "postgres:" + pg.Code
	}
	if errors.Is(err, store.ErrUserNotFound) || errors.Is(err, store.ErrGroupNotFound) || errors.Is(err, store.ErrRuleNotFound) || errors.Is(err, store.ErrSessionNotFound) {
		return "not_found"
	}
	return fmt.Sprintf("%T", err)
}

func logSafeError(operation string, err error) {
	log.Printf("api operation=%s error_type=%s", operation, safeErrorCode(err))
}

// GatewayStore is the gateway-facing persistence surface used by the API.
type GatewayStore interface {
	Register(ctx context.Context, token string, g store.Gateway, bootstrap bool, staleAfter time.Duration) (store.Gateway, error)
	ArmRebind(ctx context.Context, id string, d time.Duration) error
	SetAutoConnect(ctx context.Context, id string, enabled bool) error
	Nack(ctx context.Context, gatewayID string, ids []int64, reason string, attempts int) error
	FailedCommands(ctx context.Context, gatewayID string, before int64, limit int) ([]store.FailedCommand, error)
	VerifyToken(ctx context.Context, token string) (store.Gateway, error)
	SubnetByID(ctx context.Context, id string) (string, error)
	Heartbeat(ctx context.Context, id string) error
	List(ctx context.Context) ([]store.Gateway, error)
	Enqueue(ctx context.Context, gatewayID, kind string, payload any) error
	Commands(ctx context.Context, gatewayID string, since int64, limit int) ([]store.GatewayCommand, error)
	Ack(ctx context.Context, gatewayID string, ids []int64) error
	PurgeCommands(ctx context.Context, olderThan time.Duration) (int64, error)
	PeerGateway(ctx context.Context, publicKey string) (gatewayID, ip string, err error)
	Delete(ctx context.Context, id string) error
}

type telemetryOwnershipStore interface {
	PeerTelemetryOwners(context.Context, string, []string) (map[string]store.TelemetryOwner, error)
}

var (
	_ Store        = (*store.PolicyStore)(nil)
	_ GatewayStore = (*store.GatewayStore)(nil)
)

// Server wires the auth, policy, peer and audit subsystems together.
type Server struct {
	cfg      config.Config
	auth     Authenticator
	store    Store
	ipam     peer.IPAM
	manager  peer.Manager
	firewall peer.Firewall
	pubkey   string

	gateways GatewayStore
	selector *gateway.Selector
	rdb      *redis.Client
	ipams    sync.Map

	// clock overrides time.Now for time-window evaluation in tests.
	clock func() time.Time

	// trustedProxies are the reverse proxies whose forwarding headers decide
	// the rate-limit key (BASTIO_TRUSTED_PROXIES).
	trustedProxies []netip.Prefix
	metrics        metricCounters
}

// SetGateways enables remote gateway support. With no gateways registered,
// sessions continue to use the embedded local gateway.
func (s *Server) SetGateways(gs GatewayStore, sel *gateway.Selector, rdb *redis.Client) {
	s.gateways = gs
	s.selector = sel
	s.rdb = rdb
	// The reaper runs in the same process but lives in the store package;
	// register a cleanup hook so deleted peers are also removed on their
	// gateways, not just their IP leases released.
	store.SetReaperCleanup(s.reaperPeerCleanup)
}

func (s *Server) ipamFor(subnet string) (peer.IPAM, error) {
	if v, ok := s.ipams.Load(subnet); ok {
		return v.(peer.IPAM), nil
	}
	if s.rdb == nil {
		return nil, errors.New("redis is not configured for remote gateways")
	}
	ipam, err := peer.NewRedisIPAM(s.rdb, subnet, s.cfg.Policy.SessionTTL)
	if err != nil {
		return nil, err
	}
	s.ipams.Store(subnet, ipam)
	return ipam, nil
}

func New(cfg config.Config, a Authenticator, ps Store, ipam peer.IPAM,
	manager peer.Manager, firewall peer.Firewall, pubkey string) *Server {
	s := &Server{cfg: cfg, auth: a, store: ps, ipam: ipam, manager: manager,
		firewall: firewall, pubkey: pubkey}
	// Invalid entries were rejected by config.Validate; ignore them here so a
	// bad value never widens trust.
	if prefixes, err := config.ParseTrustedProxies(cfg.Server.TrustedProxies); err == nil {
		s.trustedProxies = prefixes
	}
	return s
}

// SessionConfig is the payload a client needs to bring up its local interface.
type SessionConfig struct {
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
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Browser half of the OIDC login: start stores state + PKCE and redirects
	// to the issuer, callback exchanges the code and mints a one-time login
	// code for the CLI/UI. /token keeps only the refresh grant.
	mux.HandleFunc("GET /auth/google/start", s.authGoogleStart)
	mux.HandleFunc("GET /auth/google/callback", s.authGoogleCallback)
	mux.HandleFunc("POST /auth/login", s.loginWithCode)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("POST /sessions", s.createSession)
	mux.HandleFunc("GET /sessions/gateways", s.sessionGateways)
	mux.HandleFunc("GET /sessions/current", s.currentSession)
	mux.HandleFunc("DELETE /sessions/current", s.deleteSession)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /policy", s.getPolicy)
	mux.HandleFunc("GET /policy/stream", s.streamPolicy)
	mux.HandleFunc("POST /gateway/register", s.gatewayRegister)
	mux.HandleFunc("POST /gateway/heartbeat", s.gatewayHeartbeat)
	mux.HandleFunc("POST /gateway/telemetry", s.gatewayTelemetry)
	mux.HandleFunc("GET /gateway/state", s.gatewayState)
	mux.HandleFunc("GET /gateway/commands", s.gatewayCommands)
	mux.HandleFunc("POST /gateway/commands/ack", s.gatewayAck)
	mux.HandleFunc("POST /gateway/commands/nack", s.gatewayNack)
	mux.HandleFunc("POST /admin/gateways/", s.adminGatewayAction)
	mux.HandleFunc("POST /admin/login", s.adminLogin)
	mux.HandleFunc("GET /admin/gateways", s.adminGateways)
	mux.HandleFunc("PUT /admin/gateways/", s.adminSetGatewayAutoConnect)
	mux.HandleFunc("GET /admin/gateways/", s.adminGatewayFailedCommands)
	mux.HandleFunc("DELETE /admin/gateways/", s.adminDeleteGateway)
	mux.HandleFunc("GET /admin/users", s.adminUsers)
	mux.HandleFunc("GET /admin/users/", s.adminGetUser)
	mux.HandleFunc("PUT /admin/users/", s.adminSetUserStatus)
	mux.HandleFunc("GET /admin/groups", s.adminGroups)
	mux.HandleFunc("POST /admin/groups", s.adminCreateGroup)
	mux.HandleFunc("GET /admin/groups/", s.adminGroupsByID)
	mux.HandleFunc("PUT /admin/groups/", s.adminPutGroupsByID)
	mux.HandleFunc("DELETE /admin/groups/", s.adminDeleteGroup)
	mux.HandleFunc("GET /admin/rules", s.adminRules)
	mux.HandleFunc("POST /admin/rules", s.adminCreateRule)
	mux.HandleFunc("GET /admin/rules/", s.adminGetRule)
	mux.HandleFunc("PUT /admin/rules/", s.adminUpdateRule)
	mux.HandleFunc("DELETE /admin/rules/", s.adminDeleteRule)
	mux.HandleFunc("POST /admin/policy/test", s.adminPolicyTest)
	mux.HandleFunc("GET /admin/sessions", s.adminSessions)
	mux.HandleFunc("GET /admin/sessions/page", s.adminSessionsPage)
	mux.HandleFunc("GET /admin/dashboard", s.adminDashboard)
	mux.HandleFunc("POST /admin/sessions/revoke", s.adminRevokeSession)
	mux.HandleFunc("GET /admin/audit", s.adminAudit)
	RegisterUI(mux)
	return s.rateLimitMiddleware(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		logSafeError("api: write response", err)
	}
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": message})
}

func decode(r *http.Request, dst any) error {
	defer r.Body.Close()
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

func decodeLimit(r *http.Request, dst any, limit int64) error {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("request body too large")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func (s *Server) bearer(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", errors.New("missing bearer token")
	}
	tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if tok == "" {
		return "", errors.New("empty bearer token")
	}
	return tok, nil
}

func (s *Server) identity(r *http.Request) (*auth.Identity, string, error) {
	tok, err := s.bearer(r)
	if err != nil {
		return nil, "", err
	}
	id, err := s.auth.Validate(r.Context(), tok)
	return id, tok, err
}

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// parsePeerIP accepts both plain addresses and addresses with a prefix length
// (PostgreSQL inet::text and client state use both forms).
func parsePeerIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return net.ParseIP(s)
}

// peerIPText normalises an inet value from PostgreSQL (which renders IPv4 as
// "10.42.0.4/32") to a plain address. Lease keys and gateway command payloads
// must use the plain form: net.ParseIP rejects "10.42.0.4/32", so a cleanup
// path that passes inet text straight through silently leaks the lease and
// leaves the remote firewall rule in place.
func peerIPText(s string) string {
	if ip := parsePeerIP(s); ip != nil {
		return ip.String()
	}
	return strings.TrimSpace(s)
}

// device returns the device posture from the trusted IdP identity. Client
// headers (X-Bastio-Managed, X-Bastio-Client-Version, X-Bastio-Device-OS) are never
// consulted: they are trivially spoofable.
func (s *Server) device(id *auth.Identity) map[string]string {
	out := make(map[string]string, len(id.DevicePosture))
	for key, value := range id.DevicePosture {
		out[key] = value
	}
	return out
}

func (s *Server) rules(ctx context.Context) ([]policy.Rule, error) {
	return s.store.ListRules(ctx)
}

// authGoogleStart begins the browser login. The CLI opens this URL directly;
// context=ui is what the admin UI uses (it receives a redirect back to /ui/).
func (s *Server) authGoogleStart(w http.ResponseWriter, r *http.Request) {
	loginContext := auth.ContextCLI
	if r.URL.Query().Get("context") == string(auth.ContextUI) {
		loginContext = auth.ContextUI
	}
	u, err := s.auth.StartLogin(r.Context(), loginContext)
	if err != nil {
		// err can carry issuer URLs or driver text: log it, tell the caller
		// only what it can act on.
		logSafeError("api: auth start", err)
		writeErr(w, http.StatusBadGateway, "auth_error", "identity provider request failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u, http.StatusFound)
}

// authGoogleCallback completes the browser login. For context=cli it renders a
// page with the one-time code to paste into the terminal (the Firezone
// paste-back pattern); for context=ui it redirects to /ui/?login_code=... so
// the admin UI can exchange it.
func (s *Server) authGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if providerErr := r.URL.Query().Get("error"); providerErr != "" {
		log.Printf("api operation=auth_callback issuer_error=true")
		writeLoginPage(w, http.StatusForbidden, "Sign-in cancelled",
			"The identity provider did not complete the sign-in. Run <code>bastio login</code> to try again.")
		return
	}
	result, err := s.auth.FinishLogin(r.Context(), r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	switch {
	case errors.Is(err, auth.ErrInvalidLoginState):
		writeLoginPage(w, http.StatusBadRequest, "Sign-in link expired",
			"This sign-in link is invalid, expired or was already used. Run <code>bastio login</code> to start again.")
		return
	case errors.Is(err, auth.ErrIdentityProvider):
		logSafeError("api: auth callback", err)
		writeLoginPage(w, http.StatusBadGateway, "Sign-in failed",
			"The identity provider could not be verified. Try again in a moment.")
		return
	case err != nil:
		logSafeError("api: auth callback", err)
		writeLoginPage(w, http.StatusInternalServerError, "Sign-in failed", "Could not complete the sign-in.")
		return
	}
	// Codes are bearer credentials: never let a shared cache keep the page.
	w.Header().Set("Cache-Control", "no-store")
	if result.Context == auth.ContextUI {
		target := strings.TrimRight(s.cfg.Server.PublicURL, "/") + "/ui/?login_code=" + url.QueryEscape(result.Code)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	writeLoginPage(w, http.StatusOK, "Signed in",
		"Paste this code into the terminal:<br><code class=\"login-code\">"+html.EscapeString(result.Code)+"</code><br>"+
			"This code can be used once and expires in 5 minutes.")
}

// writeLoginPage renders the tiny, self-contained page the browser sees after
// the callback. It is intentionally free of assets and scripts: the page may be
// served before the admin UI exists and must work behind any proxy.
func writeLoginPage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s · Bastio</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1.5rem;line-height:1.5;color:#111;background:#fff}
 h1{font-size:1.3rem} code{background:#f3f3f3;border-radius:.35rem;padding:.15rem .4rem}
 code.login-code{display:inline-block;font-size:1.6rem;letter-spacing:.12em;margin:.75rem 0;padding:.5rem .9rem}
</style></head><body><h1>%s</h1><p>%s</p></body></html>`,
		html.EscapeString(title), html.EscapeString(title), body)
}

func (s *Server) loginWithCode(w http.ResponseWriter, r *http.Request) {
	// The browser callback only issues a one-time code; audit the actual
	// credential exchange here so each login has one final-outcome event.
	audit := func(outcome, reason string, actorID *string) {
		if s.store == nil {
			return
		}
		if err := s.store.RecordAudit(r.Context(), actorID, "auth.login", "", map[string]any{
			"context": "cli", "outcome": outcome, "reason": reason,
		}); err != nil {
			logSafeError("CLI login audit", err)
		}
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "code is required")
		return
	}
	tokens, err := s.auth.Login(r.Context(), req.Code)
	switch {
	case errors.Is(err, auth.ErrInvalidLoginCode):
		audit("failure", "invalid_code", nil)
		writeErr(w, http.StatusUnauthorized, "invalid_grant", "login code is invalid or expired")
	case errors.Is(err, auth.ErrUserDisabled):
		// Login returns no identity for disabled accounts, so the actor is unknown.
		audit("failure", "user_disabled", nil)
		writeErr(w, http.StatusForbidden, "user_disabled", "user account is disabled")
	case err != nil:
		audit("failure", "internal_error", nil)
		logSafeError("api: login", err)
		writeErr(w, http.StatusBadGateway, "login_error", "could not complete the login")
	default:
		// A login re-reads the user profile; apply it to live peers now instead
		// of at the next reconcile.
		var actorID *string
		if tokens != nil && tokens.User != nil && tokens.User.UserID != "" {
			actorID = &tokens.User.UserID
		}
		audit("success", "authenticated", actorID)
		if actorID != nil {
			s.reconcile(r.Context(), reconcileOpts{userID: *actorID, force: true})
		}
		writeJSON(w, http.StatusOK, tokens)
	}
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GrantType    string `json:"grant_type"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	// The device-code grant was removed with the old IdP. Refreshing is the only
	// remaining grant; browser logins use /auth/login.
	if req.GrantType != "refresh_token" {
		writeErr(w, http.StatusBadRequest, "unsupported_grant_type", req.GrantType)
		return
	}
	tokens, err := s.auth.Refresh(r.Context(), req.RefreshToken)
	switch {
	case errors.Is(err, auth.ErrReuseDetected):
		writeErr(w, http.StatusUnauthorized, "reuse_detected", "refresh token reused; all sessions revoked")
	case errors.Is(err, auth.ErrInvalidToken):
		writeErr(w, http.StatusUnauthorized, "invalid_grant", "invalid token")
	case errors.Is(err, auth.ErrUserDisabled):
		writeErr(w, http.StatusForbidden, "user_disabled", "user account is disabled")
	case err != nil:
		logSafeError("api: token", err)
		writeErr(w, http.StatusBadGateway, "token_error", "token request failed")
	default:
		writeJSON(w, http.StatusOK, tokens)
	}
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	id, tok, err := s.identity(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	var req struct {
		PublicKey string   `json:"public_key"`
		Gateways  []string `json:"gateways"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	key, err := wgtypes.ParseKey(req.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_key", "public key is not a valid WireGuard key")
		return
	}

	// One live peer per session. Without this check a caller can mint a new
	// key per request and fill the IP pool with unreachable peers: only the
	// newest peer is referenced by sessions.peer_id, so disconnect/reaper
	// would never clean up the earlier ones.
	sessionID, err := s.store.SessionIDByTokenHash(r.Context(), tokenHash(tok))
	if err != nil {
		writeErr(w, http.StatusForbidden, "forbidden", "token has no session")
		return
	}
	// An admin-disabled user may hold an unexpired access token, but must not
	// be able to bring up a new tunnel. Disabling also revokes existing
	// sessions; this check closes the window for tokens issued just before.
	status, err := s.store.SessionUserStatus(r.Context(), sessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "store_error", "user lookup failed")
		return
	}
	if status == "disabled" {
		writeErr(w, http.StatusForbidden, "user_disabled", "user account is disabled")
		return
	}
	// One live set of profiles per session. Every profile shares the client
	// public key, so checking any peer is enough to reject a second connect.
	existingPeers, err := s.store.PeersBySessionID(r.Context(), sessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "store_error", "peer lookup failed")
		return
	}
	if len(existingPeers) > 0 {
		writeErr(w, http.StatusConflict, "session_already_connected", "session already has a peer; disconnect first")
		return
	}

	// A public key may belong to one session only. The unique index on
	// (public_key, gateway) is the authority (and closes the race); this early
	// check just answers the common case without touching the data plane.
	if other, err := s.store.SessionIDByPeerKey(r.Context(), key.String()); err == nil && other != sessionID {
		writeErr(w, http.StatusConflict, "public_key_in_use", "this public key is already registered by another session")
		return
	}

	allRules, err := s.rules(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load rules")
		return
	}
	decision, err := policy.Aggregate(policy.Input{
		UserID: id.UserID, Groups: id.Groups, Device: s.device(id), Now: s.now(),
		Rules: allRules, DefaultAction: s.cfg.Policy.DefaultAction,
	})
	if err != nil {
		logSafeError("api policy_error", err)
		writeErr(w, http.StatusInternalServerError, "policy_error", "policy evaluation failed")
		return
	}
	if !decision.Allowed {
		writeErr(w, http.StatusForbidden, "forbidden", "no policy grants this user access")
		return
	}

	plans, err := s.selectSessionPlans(r.Context(), decision, req.Gateways)
	if err != nil {
		var selectionErr *selectionError
		if errors.As(err, &selectionErr) {
			writeErr(w, selectionErr.status, selectionErr.code, selectionErr.message)
			return
		}
		logSafeError("api gateway_error", err)
		writeErr(w, http.StatusInternalServerError, "gateway_error", "gateway request failed")
		return
	}
	if s.embeddedPlansRefused(plans) {
		writeErr(w, http.StatusServiceUnavailable, "no_gateway",
			"no healthy gateway serves these destinations and the control plane has no embedded data plane")
		return
	}

	// Every profile is provisioned with the same client keypair, but each has
	// its own IP lease and WireGuard peer on its own gateway.
	//
	// Order per profile: lease -> claim the peer row -> touch the data plane.
	// The row is inserted BEFORE anything is pushed to WireGuard or a gateway,
	// so the unique indexes (address, session+gateway, key+gateway) arbitrate
	// every race before a side effect exists, and rollback only removes what
	// THIS request created (by row, never by public key). A partial failure
	// tears down exactly the peers inserted so far (data plane -> row ->
	// lease) and releases a lease that has no row yet.
	var inserted []store.SessionPeer
	var pending net.IP // leased but its row is not inserted yet
	rollback := func() {
		ctx, cancel := s.detached(r.Context())
		defer cancel()
		_ = s.teardownPeers(ctx, sessionID, inserted)
		if pending != nil {
			s.releaseLease(ctx, sessionID, pending.String())
			pending = nil
		}
	}

	profiles := make([]SessionProfile, 0, len(plans))
	var primaryIP, primarySubnet string
	for i, plan := range plans {
		subnet := s.cfg.WireGuard.Subnet
		activeIPAM := s.ipam
		gatewayID := ""
		if plan.gateway != nil {
			if s.gateways == nil {
				rollback()
				writeErr(w, http.StatusServiceUnavailable, "gateway_disabled", "gateway support is disabled")
				return
			}
			gatewayID = plan.gateway.ID
			subnet = plan.gateway.Subnet
			activeIPAM, err = s.ipamFor(subnet)
			if err != nil {
				rollback()
				logSafeError("api ipam_error", err)
				writeErr(w, http.StatusServiceUnavailable, "ipam_error", "IP allocation failed")
				return
			}
		}

		var ip net.IP
		for attempt := 1; ; attempt++ {
			ip, err = activeIPAM.Lease(r.Context(), sessionID)
			if err != nil {
				rollback()
				logSafeError("api ipam_error", err)
				writeErr(w, http.StatusServiceUnavailable, "ipam_error", "IP allocation failed")
				return
			}
			pending = ip
			peerRowID, insertErr := s.store.InsertPeer(r.Context(), key.String(), ip.String(),
				sessionID, gatewayID, decision.Version)
			err = insertErr
			if err == nil {
				// Keep the actual row ID for data-plane provisioning and telemetry.
				inserted = append(inserted, store.SessionPeer{ID: peerRowID, PublicKey: key.String(), IP: ip.String(), GatewayID: gatewayID})
				break
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
				rollback()
				writeErr(w, http.StatusInternalServerError, "store_error", "could not record the peer")
				return
			}
			if pgErr.ConstraintName == "peers_assigned_ip_key" {
				// A peer row owns this address although Redis handed it out:
				// its lease was lost. Repair the lease for the row's owner and
				// try the next address; never touch the existing peer.
				s.repairStaleLease(r.Context(), activeIPAM, ip, sessionID)
				pending = nil
				if attempt >= maxLeaseAttempts {
					rollback()
					writeErr(w, http.StatusServiceUnavailable, "ipam_error", "no free address available")
					return
				}
				continue
			}
			// Per-(session, gateway) or per-(key, gateway) uniqueness: either a
			// concurrent connect of this session won, or the key belongs to
			// another session. Roll back only what this request inserted.
			rollback()
			if existing, perr := s.store.PeersBySessionID(r.Context(), sessionID); perr == nil && len(existing) > 0 {
				writeErr(w, http.StatusConflict, "session_already_connected", "session already has a peer; disconnect first")
			} else {
				writeErr(w, http.StatusConflict, "public_key_in_use", "this public key is already registered by another session")
			}
			return
		}
		pending = nil
		peerRowID := inserted[len(inserted)-1].ID

		// The server must accept the derived IPv6 source too, otherwise
		// WireGuard drops IPv6 packets before the ip6 table can enforce policy.
		allowedPeerIPs := peerAllowedIPs(ip)
		assignedIPv6 := ""
		if v6 := peer.PeerIPv6(ip); v6 != nil {
			assignedIPv6 = v6.String() + "/128"
		}
		cp := clientPolicy(ip.String(), key.String(), decision, plan.dests)

		if plan.gateway != nil {
			if err := s.gateways.Enqueue(r.Context(), gatewayID, "peer_add", store.PeerAddPayload{
				PeerID: peerRowID, PublicKey: key.String(), AssignedIP: ip.String(), AllowedIPs: allowedPeerIPs,
			}); err != nil {
				rollback()
				logSafeError("api gateway_error", err)
				writeErr(w, http.StatusBadGateway, "gateway_error", "gateway request failed")
				return
			}
			if err := s.gateways.Enqueue(r.Context(), gatewayID, "firewall_apply",
				firewallPayload(ip.String(), key.String(), cp)); err != nil {
				rollback()
				logSafeError("api gateway_error", err)
				writeErr(w, http.StatusBadGateway, "gateway_error", "gateway request failed")
				return
			}
		} else {
			if s.manager != nil {
				if err := s.manager.AddPeer(r.Context(), peer.Peer{
					ID: peerRowID, PublicKey: key.String(), AssignedIP: ip, AllowedIPs: allowedPeerIPs,
				}); err != nil {
					rollback()
					logSafeError("api wireguard_error", err)
					writeErr(w, http.StatusBadGateway, "wireguard_error", "WireGuard operation failed")
					return
				}
			}
			if s.firewall != nil {
				if err := s.firewall.ApplyClient(r.Context(), cp); err != nil {
					rollback()
					logSafeError("api firewall_error", err)
					writeErr(w, http.StatusBadGateway, "firewall_error", "firewall operation failed")
					return
				}
			}
		}

		iface, endpoint, serverPub := s.cfg.WireGuard.Interface, s.cfg.WireGuard.Endpoint, s.pubkey
		gatewayName := "embedded"
		if plan.gateway != nil {
			iface, endpoint, serverPub = plan.gateway.Interface, plan.gateway.Endpoint, plan.gateway.PublicKey
			gatewayName = plan.gateway.Name
		}
		profiles = append(profiles, SessionProfile{
			Index: i, GatewayID: gatewayID, GatewayName: gatewayName,
			Interface: iface, ServerPublicKey: serverPub, Endpoint: endpoint,
			AssignedIP: ip.String() + "/32", AssignedIPv6: assignedIPv6,
			AllowedIPs: plan.allowedIPs,
			DNS:        decision.DNS, MTU: s.cfg.WireGuard.MTU,
		})
		if i == 0 {
			primaryIP, primarySubnet = ip.String(), subnet
		}
	}

	auditMeta := map[string]any{
		"ip": primaryIP, "policy_version": decision.Version,
		"subnet": primarySubnet, "profiles": len(profiles),
	}
	for k, v := range s.auditRequestMeta(r) {
		if _, exists := auditMeta[k]; !exists {
			auditMeta[k] = v
		}
	}
	if profiles[0].GatewayID != "" {
		auditMeta["gateway"] = profiles[0].GatewayName
	}
	auditErr := s.store.RecordAudit(r.Context(), &id.UserID, "session.create", sessionID, auditMeta)
	if auditErr != nil {
		logSafeError("session audit failed: action=session.create", auditErr)
	}

	dns := decision.DNS
	if dns == "" {
		dns = s.cfg.WireGuard.DNS
	}
	// The flat field and profile 0 must describe the same connection, even
	// when DNS comes from the server default rather than the rule.
	for i := range profiles {
		profiles[i].DNS = dns
	}
	primary := profiles[0]
	response := sessionResponse{
		SessionConfig: SessionConfig{
			Interface: primary.Interface, ServerPubKey: primary.ServerPublicKey,
			Endpoint: primary.Endpoint, AssignedIP: primary.AssignedIP,
			AssignedIPv6: primary.AssignedIPv6, AllowedIPs: primary.AllowedIPs,
			DNS: dns, MTU: primary.MTU,
			ExpiresIn: int(s.cfg.Policy.SessionTTL.Seconds()), PolicyVersion: policy.UserVersion(decision),
		},
		Profiles:  profiles,
		Selection: true,
	}
	if auditErr != nil {
		response.Warnings = []string{"session created but audit recording failed; check server logs"}
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) currentSession(w http.ResponseWriter, r *http.Request) {
	id, _, err := s.identity(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	rules, err := s.rules(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load current session")
		return
	}
	decision, err := policy.Aggregate(policy.Input{UserID: id.UserID, Groups: id.Groups,
		Device: s.device(id), Now: time.Now(), Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction})
	if err != nil {
		logSafeError("api policy_error", err)
		writeErr(w, http.StatusInternalServerError, "policy_error", "policy evaluation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": id, "policy_version": policy.UserVersion(decision), "default_action": s.cfg.Policy.DefaultAction,
	})
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	id, tok, err := s.identity(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	var req struct {
		PublicKey string `json:"public_key"`
		IP        string `json:"assigned_ip"`
		// KeepSession removes the peers/leases but leaves the access token
		// valid. Used by `bastio connect` to replace a tunnel without a new
		// login; a normal disconnect still revokes the session.
		KeepSession bool `json:"keep_session"`
	}
	_ = decode(r, &req)

	// Only the caller's own session peers may be torn down. Resolve them from
	// the authenticated token, never from the request body.
	sessionID, err := s.store.SessionIDByTokenHash(r.Context(), tokenHash(tok))
	if err != nil {
		writeErr(w, http.StatusForbidden, "forbidden", "token has no session")
		return
	}
	peers, err := s.store.PeersBySessionID(r.Context(), sessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "store_error", "session lookup failed")
		return
	}
	peerKey := ""
	if len(peers) > 0 {
		peerKey = peers[0].PublicKey // all profiles share one keypair
	}
	if req.PublicKey != "" && req.PublicKey != peerKey {
		writeErr(w, http.StatusForbidden, "forbidden", "public key does not belong to this session")
		return
	}
	if ip := strings.TrimSpace(req.IP); ip != "" {
		matches := false
		for _, p := range peers {
			a, b := parsePeerIP(ip), parsePeerIP(p.IP)
			if a != nil && b != nil && a.Equal(b) {
				matches = true
				break
			}
		}
		if !matches {
			writeErr(w, http.StatusForbidden, "forbidden", "assigned IP does not belong to this session")
			return
		}
	}

	// Tear down every profile: data plane first, then the rows, then the
	// leases (see teardownPeers). A failed removal keeps its row and lease; the
	// reaper retries it for the now revoked session.
	teardownErr := s.teardownPeers(r.Context(), sessionID, peers)
	if req.KeepSession {
		// The caller continues with the same session. Reporting success while
		// a peer row survived would only make the next POST /sessions return
		// 409, so surface the failure and let the client keep its state.
		if teardownErr != nil {
			writeErr(w, http.StatusBadGateway, "teardown_error",
				"could not remove every peer; the session was kept")
			return
		}
		auditErr := s.store.RecordAudit(r.Context(), &id.UserID, "session.replace", sessionID, s.auditRequestMeta(r))
		if auditErr != nil {
			logSafeError("session audit failed: action=session.replace", auditErr)
		}
		response := map[string]any{"status": "disconnected"}
		if auditErr != nil {
			response["warnings"] = []string{"session replaced but audit recording failed; check server logs"}
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	if err := s.auth.Revoke(r.Context(), tok); err != nil {
		logSafeError("session revoke failed", err)
		writeErr(w, http.StatusBadGateway, "revoke_error", "could not revoke the token")
		return
	}
	auditErr := s.store.RecordAudit(r.Context(), &id.UserID, "session.delete", sessionID, s.auditRequestMeta(r))
	if auditErr != nil {
		logSafeError("session audit failed: action=session.delete", auditErr)
	}
	response := map[string]any{"status": "revoked"}
	if auditErr != nil {
		response["warnings"] = []string{"session revoked but audit recording failed; check server logs"}
	}
	writeJSON(w, http.StatusOK, response)
}

// logout revokes the presented token. `bastio logout` tears down its local
// tunnel first, but a client can also call this endpoint directly, so any
// server-side peers/leases still linked to the token are cleaned up here too.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	tok, err := s.bearer(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	// Resolve the session BEFORE revoking: afterwards the token no longer maps
	// to it. The CLI presents its refresh token here, which is not the hash the
	// session row stores, so look it up through the auth service as well.
	sessionID := ""
	if s.store != nil {
		if id, err := s.store.SessionIDByTokenHash(r.Context(), tokenHash(tok)); err == nil {
			sessionID = id
		}
	}
	if sessionID == "" {
		if resolver, ok := s.auth.(interface {
			SessionForToken(context.Context, string) (string, error)
		}); ok {
			if id, err := resolver.SessionForToken(r.Context(), tok); err == nil {
				sessionID = id
			}
		}
	}
	if err := s.auth.Revoke(r.Context(), tok); err != nil {
		logSafeError("logout revoke failed", err)
		writeErr(w, http.StatusBadGateway, "revoke_error", "could not revoke the token")
		return
	}
	cleanupFailed := false
	if s.store != nil && sessionID != "" {
		if err := s.cleanupSessionPeer(r.Context(), sessionID); err != nil {
			logSafeError("logout peer cleanup failed", err)
			cleanupFailed = true
		}
	}
	response := map[string]any{"status": "revoked"}
	if cleanupFailed {
		response["warnings"] = []string{"token revoked but peer cleanup failed; cleanup will be retried"}
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id, _, err := s.identity(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	port, _ := strconv.Atoi(r.URL.Query().Get("port"))
	rules, err := s.rules(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load policy")
		return
	}
	d, err := policy.EvaluateFull(policy.Input{
		UserID: id.UserID, Groups: id.Groups, Device: s.device(id), Now: time.Now(),
		Destination: r.URL.Query().Get("dest"), Port: port, Protocol: r.URL.Query().Get("proto"),
		Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction,
	})
	if err != nil {
		logSafeError("api policy_error", err)
		writeErr(w, http.StatusBadRequest, "policy_error", "policy evaluation failed")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) streamPolicy(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.identity(r); err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	want, _ := strconv.Atoi(r.URL.Query().Get("version"))
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		// Re-resolve the identity every tick: groups and posture are read from
		// the database, so a membership change reaches the stream within one
		// interval instead of being frozen at the request start.
		id, _, ierr := s.identity(r)
		if ierr != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
			return
		}
		rules, err := s.rules(r.Context())
		if err != nil {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusInternalServerError, "store_error", "could not load policy")
			return
		}
		d, err := policy.Aggregate(policy.Input{UserID: id.UserID, Groups: id.Groups,
			Device: s.device(id), Now: s.now(), Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction})
		if err != nil {
			logSafeError("api policy_error", err)
			writeErr(w, http.StatusInternalServerError, "policy_error", "policy evaluation failed")
			return
		}
		if v := policy.UserVersion(d); v != want {
			writeJSON(w, http.StatusOK, map[string]any{"policy_version": v, "changed": true})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-ticker.C:
		}
	}
}

// ---- admin endpoints ----
// POST /admin/login, requireAdmin and audit-actor handling live in adminauth.go.

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		logSafeError("admin users: list failed", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load users")
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) adminGroups(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	groups, err := s.store.ListGroups(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load groups")
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

// groupByID looks up a group through ListGroups so the admin API can keep a
// legacy source=idp row read-only. Migration 0012 converts every IdP group to
// local, but a row left behind by a failed migration must never become a way to
// grant rights implicitly.
func (s *Server) groupByID(ctx context.Context, id string) (store.GroupRow, error) {
	if gs, ok := s.store.(interface {
		GroupByID(context.Context, string) (store.GroupRow, error)
	}); ok {
		return gs.GroupByID(ctx, id)
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		return store.GroupRow{}, err
	}
	for _, g := range groups {
		if g.ID == id {
			return g, nil
		}
	}
	return store.GroupRow{}, store.ErrGroupNotFound
}

// groupInUse reports whether any rule names the group as a subject. Rule
// subjects reference groups by NAME, so renaming or deleting a referenced group
// silently strips the rule from its members (or points it at a dead name).
func (s *Server) groupInUse(ctx context.Context, name string) (bool, error) {
	rules, err := s.rules(ctx)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		for _, g := range rule.Subjects.Groups {
			if g == name {
				return true, nil
			}
		}
	}
	return false, nil
}

// CleanupUserSessions tears down the peers of every session of a user. It is
// the auth service's hook for a confirmed refresh-token reuse: the sessions are
// already revoked, the peers must not outlive them until the next reaper pass.
func (s *Server) CleanupUserSessions(ctx context.Context, userID string) {
	sessions, err := s.store.SessionsByUser(ctx, userID)
	if err != nil {
		logSafeError("api: cleanup sessions of a user", err)
		return
	}
	for _, session := range sessions {
		if err := s.cleanupSessionPeer(ctx, session.ID); err != nil {
			logSafeError("refresh reuse peer cleanup failed", err)
		}
	}
}

func (s *Server) adminCreateGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}
	if req.Source == "idp" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "IdP groups no longer exist; create a local group")
		return
	}
	id, err := s.store.CreateGroup(r.Context(), req.Name, req.Source)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not create group")
		return
	}
	auditOK := s.adminAuditEvent(r, "group.create", id, map[string]any{"name": req.Name, "source": req.Source})
	writeJSON(w, http.StatusCreated, auditWarning(map[string]any{"id": id}, auditOK, "group creation"))
}

// reconcileFirewalls recomputes and re-applies the server-side policy for
// every live peer after anything that changes a decision: admin rule change,
// group membership/rename/delete, user disable, login (identity refresh) and
// the periodic time-window pass. Clients only learn about new routes through
// /policy/stream; without this the data plane keeps enforcing the old
// grants until the user reconnects, leaving a window where a revoked grant
// still permits traffic.
//
// Each peer is evaluated against its own trusted identity (local groups and,
// for legacy rules, the stored device posture). Embedded peers are applied with one
// atomic ruleset (Sync); remote peers get a firewall_apply command each
// through the queue, which is the authoritative transport and works from any
// replica. It runs detached from the request context (a client that hangs up
// must not leave the data plane half re-applied) and returns the number of
// failures so admin handlers can warn instead of silently reporting success.
func (s *Server) reconcileFirewalls(ctx context.Context) (failed int) {
	_, failed = s.reconcile(ctx, reconcileOpts{force: true})
	return failed
}

// SyncEmbedded pushes the full desired state of the embedded data plane: the
// WireGuard peer set and the firewall of every live embedded peer. bastiod calls
// it on start, before serving: peers survive a restart in the kernel while the
// firewall's in-memory client list does not, so without it the first apply
// after a restart would build a ruleset that knows only the newest client.
// Even with no peers it installs the default-drop table for the VPN interface.
func (s *Server) SyncEmbedded(ctx context.Context) error {
	if s.firewall == nil {
		return nil
	}
	peers, err := s.evaluatePeers(ctx)
	if err != nil {
		return err
	}
	var policies []peer.ClientPolicy
	var wgPeers []peer.Peer
	for _, ep := range peers {
		if ep.Peer.GatewayID != "" {
			continue
		}
		policies = append(policies, ep.Client)
		ip := parsePeerIP(ep.Peer.IP)
		if ip == nil {
			continue
		}
		wgPeers = append(wgPeers, peer.Peer{
			ID: ep.Peer.ID, PublicKey: ep.Peer.PublicKey, AssignedIP: ip, AllowedIPs: peerAllowedIPs(ip),
		})
	}
	if err := s.firewall.Sync(ctx, policies); err != nil {
		return fmt.Errorf("embedded firewall sync: %w", err)
	}
	if syncer, ok := s.manager.(peer.PeerSyncer); ok {
		if err := syncer.SyncPeers(ctx, wgPeers); err != nil {
			return fmt.Errorf("embedded wireguard sync: %w", err)
		}
	}
	return nil
}

// peerAllowedIPs is the AllowedIPs set of a peer: its IPv4 lease and the
// IPv6 address derived from it. The data plane must accept both source
// addresses or WireGuard drops IPv6 packets before nftables can enforce them.
func peerAllowedIPs(ip net.IP) []string {
	out := []string{ip.String() + "/32"}
	if v6 := peer.PeerIPv6(ip); v6 != nil {
		out = append(out, v6.String()+"/128")
	}
	return out
}

// detached returns a context that survives cancellation of the request that
// triggered the work, bounded by a timeout.
func (s *Server) detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
}

// withReconcileWarning adds a warning to an admin response when the policy
// could not be re-applied to every live peer; the change itself is stored, but
// the operator must know some data planes may still enforce the old policy
// until the next periodic reconcile.
func withReconcileWarning(body map[string]any, failed int) map[string]any {
	if failed > 0 {
		body["warnings"] = []string{fmt.Sprintf(
			"policy saved but %d firewall update(s) failed; affected peers keep the previous policy until the next reconcile", failed)}
	}
	return body
}

func mergeWarnings(body map[string]any, warnings ...string) map[string]any {
	current, _ := body["warnings"].([]string)
	for _, warning := range warnings {
		if warning != "" {
			current = append(current, warning)
		}
	}
	if len(current) > 0 {
		body["warnings"] = current
	}
	return body
}

func auditWarning(body map[string]any, ok bool, action string) map[string]any {
	if !ok {
		return mergeWarnings(body, action+" committed but audit recording failed; check server logs")
	}
	return body
}

func appendWarning(v any, warning string) []string {
	if list, ok := v.([]string); ok {
		return append(list, warning)
	}
	return []string{warning}
}

func (s *Server) adminRules(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rules, err := s.rules(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load rules")
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) adminCreateRule(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rule, hasEnabled, err := decodeRuleBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid rule request")
		return
	}
	// An explicit "enabled" value is stored as sent. Omission keeps the
	// historical default of true so existing admin tooling keeps working.
	if !hasEnabled {
		rule.Enabled = true
	}
	if rule.Name == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}
	// Validate before persisting: one malformed rule would otherwise make
	// every policy evaluation fail globally. Protocols are lowercased and DNS
	// trimmed first so a rule has a single canonical spelling.
	rule = policy.NormalizeRule(rule)
	if err := policy.ValidateRule(rule); err != nil {
		message := "rule failed validation"
		if strings.Contains(err.Error(), "device posture is not supported") {
			message = "device posture is not supported without an IdP that issues it"
		}
		writeErr(w, http.StatusBadRequest, "invalid_rule", message)
		return
	}
	id, err := s.store.CreateRule(r.Context(), rule)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not create rule")
		return
	}
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "rule.create", id, map[string]any{
		"name": rule.Name, "enabled": rule.Enabled,
	})
	body := withReconcileWarning(map[string]any{"id": id}, failed)
	body = auditWarning(body, auditOK, "rule creation")
	writeJSON(w, http.StatusCreated, body)
}

func (s *Server) adminDeleteRule(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/admin/rules/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "rule id is required")
		return
	}
	if err := s.store.DeleteRule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrRuleNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "rule not found")
		} else {
			logSafeError("admin rule delete failed", err)
			writeErr(w, http.StatusBadGateway, "store_error", "could not delete rule")
		}
		return
	}
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "rule.delete", id, nil)
	body := withReconcileWarning(map[string]any{"status": "deleted"}, failed)
	body = auditWarning(body, auditOK, "rule deletion")
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) adminPolicyTest(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		UserID   string            `json:"user_id"`
		Groups   []string          `json:"groups"`
		Dest     string            `json:"dest"`
		Port     int               `json:"port"`
		Protocol string            `json:"protocol"`
		Device   map[string]string `json:"device"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	rules, err := s.rules(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load rules")
		return
	}
	d, err := policy.EvaluateFull(policy.Input{UserID: req.UserID, Groups: req.Groups,
		Destination: req.Dest, Port: req.Port, Protocol: req.Protocol, Device: req.Device,
		Now: time.Now(), Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction})
	if err != nil {
		logSafeError("api policy_error", err)
		writeErr(w, http.StatusBadRequest, "policy_error", "policy evaluation failed")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) adminSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	sessions, err := s.store.Sessions(r.Context(), limit)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load sessions")
		return
	}
	s.enrichSessionTelemetry(r.Context(), sessions)
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) adminSessionsPage(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	ps, ok := s.store.(sessionPageStore)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load sessions")
		return
	}
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeErr(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	state := q.Get("state")
	if state != "" && state != "all" && state != "active" && state != "expired" && state != "revoked" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "state must be all, active, expired or revoked")
		return
	}
	if state == "all" {
		state = ""
	}
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 200 || !utf8.ValidString(search) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "search is too long")
		return
	}
	var before time.Time
	var beforeID string
	if q.Get("before") != "" || q.Get("before_id") != "" {
		var err error
		before, err = time.Parse(time.RFC3339Nano, q.Get("before"))
		if err != nil || q.Get("before_id") == "" || strings.TrimSpace(q.Get("before")) == "" {
			writeErr(w, http.StatusBadRequest, "invalid_request", "before and before_id must be a valid cursor pair")
			return
		}
		if !validUUID(q.Get("before_id")) || strings.ToLower(q.Get("before_id")) != q.Get("before_id") {
			writeErr(w, http.StatusBadRequest, "invalid_request", "before_id must be a UUID")
			return
		}
		beforeID = q.Get("before_id")
	}
	if !before.IsZero() && before.After(time.Now()) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "cursor timestamp is outside the accepted range")
		return
	}
	gatewayID := q.Get("gateway_id")
	embedded := gatewayID == "embedded"
	if gatewayID == "embedded" {
		gatewayID = ""
	}
	if gatewayID != "" && !validUUID(gatewayID) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "gateway_id must be a UUID")
		return
	}
	page, err := ps.SessionsPage(r.Context(), store.SessionPageFilter{Limit: limit, BeforeIssuedAt: before, BeforeID: beforeID, Search: search, State: state, GatewayID: gatewayID, Embedded: embedded})
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load sessions")
		return
	}
	s.enrichSessionTelemetry(r.Context(), page.Items)
	writeJSON(w, http.StatusOK, map[string]any{"items": page.Items, "has_more": page.HasMore, "next_before": page.NextIssuedAt, "next_before_id": page.NextID, "total": page.Total, "filtered": page.Filtered, "counts": map[string]int{"active": page.Active, "expired": page.Expired, "revoked": page.Revoked}, "filtered_counts": map[string]int{"active": page.FilteredActive, "expired": page.FilteredExpired, "revoked": page.FilteredRevoked}})
}

func validUUID(v string) bool {
	v = strings.ReplaceAll(v, "-", "")
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	db, ok := s.store.(dashboardStore)
	if !ok {
		logSafeError("api: dashboard counts", errors.New("dashboard store unavailable"))
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load dashboard snapshot")
		return
	}
	counts, err := db.DashboardCounts(r.Context())
	if err != nil {
		logSafeError("api: dashboard counts", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load dashboard snapshot")
		return
	}
	result := map[string]any{
		"snapshot_at": time.Now().UTC(),
		"users":       map[string]int{"total": counts.UsersTotal, "active": counts.UsersActive, "disabled": counts.UsersDisabled},
		"sessions":    map[string]int{"active": counts.SessionsActive, "peers": counts.PeersActive},
		"rules":       map[string]int{"enabled": counts.RulesEnabled},
	}
	if s.gateways != nil {
		gateways, err := s.gateways.List(r.Context())
		if err != nil {
			logSafeError("api: dashboard gateways", err)
			writeErr(w, http.StatusInternalServerError, "store_error", "could not load dashboard snapshot")
			return
		}
		staleAfter := s.cfg.Gateway.StaleAfter
		if staleAfter <= 0 {
			staleAfter = 2 * time.Minute
		}
		now := time.Now()
		gatewayCounts := map[string]int{"total": len(gateways), "healthy": 0, "stale": 0, "offline": 0, "failed_commands": 0}
		for i := range gateways {
			g := &gateways[i]
			gatewayCounts["failed_commands"] += g.FailedCommands
			if g.Status == "offline" {
				gatewayCounts["offline"]++
			} else if g.Status == "online" && !g.LastSeen.IsZero() && now.Sub(g.LastSeen) <= staleAfter {
				gatewayCounts["healthy"]++
			} else {
				gatewayCounts["stale"]++
			}
		}
		markGatewayHealth(gateways, staleAfter, now)
		result["gateways"] = gatewayCounts
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) adminRevokeSession(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		ID string `json:"session_id"`
	}
	if err := decode(r, &req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "session_id is required")
		return
	}
	status := "revoked"
	err := s.store.RevokeSession(r.Context(), req.ID)
	switch {
	case errors.Is(err, store.ErrSessionAlreadyRevoked):
		status = "already_revoked"
	case errors.Is(err, store.ErrSessionNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "session not found")
		return
	case err != nil:
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		return
	}
	// Admin revocation must tear down the live peer now, not at the next
	// reaper pass: release leases, drop embedded state, enqueue gateway
	// cleanup and remove the peer row. The reaper's later pass is a no-op.
	cleanupFailed := false
	if err := s.cleanupSessionPeer(r.Context(), req.ID); err != nil {
		logSafeError("admin session revoke cleanup failed", err)
		cleanupFailed = true
	}
	auditOK := s.adminAuditEvent(r, "session.revoke", req.ID, map[string]any{"result": status})
	response := map[string]any{"status": status}
	response = auditWarning(response, auditOK, "session revocation")
	if cleanupFailed {
		response["warnings"] = appendWarning(response["warnings"], "session revoked but peer cleanup failed; cleanup will be retried")
	}
	writeJSON(w, http.StatusOK, response)
}

func adminPathID(r *http.Request, prefix string) (string, bool) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

// parseAuditTime accepts RFC3339 timestamps (what the admin UI sends) and
// plain YYYY-MM-DD dates for API callers. A date-only lower bound starts at
// 00:00:00 UTC; a date-only upper bound covers the entire UTC day through
// 23:59:59.999999999 UTC so events on that date are included.
func parseAuditTime(raw string, endOfDay bool) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.Add(24*time.Hour - time.Nanosecond), true
		}
		return t, true
	}
	return time.Time{}, false
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	filter := store.AuditFilter{
		Action:  strings.TrimSpace(q.Get("action")),
		Actor:   strings.TrimSpace(q.Get("actor")),
		Target:  strings.TrimSpace(q.Get("target")),
		Outcome: strings.TrimSpace(q.Get("outcome")),
		Limit:   limit,
	}
	if filter.Outcome != "" {
		if filter.Outcome != "success" && filter.Outcome != "failure" {
			writeErr(w, http.StatusBadRequest, "invalid_request", "outcome must be success or failure")
			return
		}
	}
	var ok bool
	if filter.From, ok = parseAuditTime(strings.TrimSpace(q.Get("from")), false); !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "from must be RFC3339 or YYYY-MM-DD")
		return
	}
	if filter.To, ok = parseAuditTime(strings.TrimSpace(q.Get("to")), true); !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "to must be RFC3339 or YYYY-MM-DD")
		return
	}
	if filter.From.After(filter.To) && !filter.From.IsZero() && !filter.To.IsZero() {
		writeErr(w, http.StatusBadRequest, "invalid_request", "from must not be after to")
		return
	}
	if raw := strings.TrimSpace(q.Get("before")); raw != "" {
		before, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || before <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid_request", "before must be a positive event id")
			return
		}
		filter.Before = before
	}
	// Fetch one extra row so the response can report has_more accurately even
	// when the total happens to be an exact multiple of limit. The response
	// body stays a plain array for backward compatibility; the flag travels in
	// a response header.
	probe := filter
	probe.Limit = limit + 1
	events, err := s.store.AuditQuery(r.Context(), probe)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load audit events")
		return
	}
	hasMore := len(events) > limit
	if hasMore {
		events = events[:limit]
	}
	w.Header().Set("X-Audit-Has-More", strconv.FormatBool(hasMore))
	writeJSON(w, http.StatusOK, events)
}

// ---- admin: rules ----

// decodeRuleBody parses a rule the same way for create and update. The
// enabled flag is reported separately so an update that omits it can keep the
// stored value instead of silently enabling a disabled rule.
func decodeRuleBody(r *http.Request) (policy.Rule, bool, error) {
	var body json.RawMessage
	if err := decode(r, &body); err != nil {
		return policy.Rule{}, false, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return policy.Rule{}, false, err
	}
	var rule policy.Rule
	if err := json.Unmarshal(body, &rule); err != nil {
		return policy.Rule{}, false, err
	}
	raw, hasEnabled := fields["enabled"]
	if hasEnabled {
		var enabled bool
		if err := json.Unmarshal(raw, &enabled); err != nil {
			return policy.Rule{}, false, errors.New("enabled must be a boolean")
		}
		rule.Enabled = enabled
	}
	return rule, hasEnabled, nil
}

func (s *Server) adminGetRule(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, ok := adminPathID(r, "/admin/rules/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "rule id is required")
		return
	}
	rule, err := s.store.GetRule(r.Context(), id)
	if errors.Is(err, store.ErrRuleNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "rule not found")
		return
	}
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load rule")
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) adminUpdateRule(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, ok := adminPathID(r, "/admin/rules/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "rule id is required")
		return
	}
	rule, hasEnabled, err := decodeRuleBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid rule request")
		return
	}
	if !hasEnabled {
		current, err := s.store.GetRule(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrRuleNotFound) {
				writeErr(w, http.StatusNotFound, "not_found", "rule not found")
			} else {
				logSafeError("load rule for update", err)
				writeErr(w, http.StatusInternalServerError, "store_error", "could not load rule")
			}
			return
		}
		rule.Enabled = current.Enabled
	}
	if rule.Name == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}
	rule = policy.NormalizeRule(rule)
	if err := policy.ValidateRule(rule); err != nil {
		message := "rule failed validation"
		if strings.Contains(err.Error(), "device posture is not supported") {
			message = "device posture is not supported without an IdP that issues it"
		}
		writeErr(w, http.StatusBadRequest, "invalid_rule", message)
		return
	}
	if err := s.store.UpdateRule(r.Context(), id, rule); err != nil {
		if errors.Is(err, store.ErrRuleNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "rule not found")
			return
		}
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		return
	}
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "rule.update", id, map[string]any{
		"name": rule.Name, "enabled": rule.Enabled,
	})
	body := withReconcileWarning(map[string]any{"id": id, "status": "updated"}, failed)
	writeJSON(w, http.StatusOK, auditWarning(body, auditOK, "rule update"))
}

// ---- admin: groups and membership ----

func (s *Server) adminGroupsByID(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/groups/"), "/")
	if strings.HasSuffix(rest, "/members") {
		s.adminGroupMembers(w, r, strings.TrimSuffix(rest, "/members"))
		return
	}
	id, ok := adminPathID(r, "/admin/groups/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group id is required")
		return
	}
	groups, err := s.store.ListGroups(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load group")
		return
	}
	for _, g := range groups {
		if g.ID == id {
			writeJSON(w, http.StatusOK, g)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "group not found")
}

func (s *Server) adminPutGroupsByID(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/groups/"), "/")
	if strings.HasSuffix(rest, "/members") {
		s.adminSetGroupMembers(w, r, strings.TrimSuffix(rest, "/members"))
		return
	}
	id, ok := adminPathID(r, "/admin/groups/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group id is required")
		return
	}
	var req struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}
	if req.Source != "" && req.Source != "local" && req.Source != "idp" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "source must be local or idp")
		return
	}
	if req.Source == "" {
		req.Source = "local"
	}
	current, err := s.groupByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrGroupNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
		} else {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		}
		return
	}
	if current.Source == "idp" {
		writeErr(w, http.StatusForbidden, "idp_group_readonly", "legacy IdP groups cannot be edited here")
		return
	}
	if req.Source != current.Source {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group source cannot be changed")
		return
	}
	if req.Name != current.Name {
		inUse, err := s.groupInUse(r.Context(), current.Name)
		if err != nil {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusInternalServerError, "store_error", "backend request failed")
			return
		}
		if inUse {
			writeErr(w, http.StatusConflict, "group_in_use",
				"a rule references this group by name; update the rule first")
			return
		}
	}
	if err := s.store.UpdateGroup(r.Context(), id, req.Name, req.Source); err != nil {
		if errors.Is(err, store.ErrGroupNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
			return
		}
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		return
	}
	// The new name may match a rule that referenced it before the group existed.
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "group.update", id, map[string]any{"name": req.Name, "source": req.Source})
	body := withReconcileWarning(map[string]any{"id": id, "status": "updated"}, failed)
	writeJSON(w, http.StatusOK, auditWarning(body, auditOK, "group update"))
}

func (s *Server) adminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, ok := adminPathID(r, "/admin/groups/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group id is required")
		return
	}
	current, err := s.groupByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrGroupNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
		} else {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		}
		return
	}
	if current.Source == "idp" {
		writeErr(w, http.StatusForbidden, "idp_group_readonly", "legacy IdP groups cannot be deleted here")
		return
	}
	inUse, err := s.groupInUse(r.Context(), current.Name)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load group members")
		return
	}
	if inUse {
		writeErr(w, http.StatusConflict, "group_in_use",
			"a rule references this group by name; update the rule first")
		return
	}
	if err := s.store.DeleteGroup(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrGroupNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
			return
		}
		logSafeError("api store_error", err)
		writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		return
	}
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "group.delete", id, nil)
	body := withReconcileWarning(map[string]any{"status": "deleted"}, failed)
	writeJSON(w, http.StatusOK, auditWarning(body, auditOK, "group deletion"))
}

func (s *Server) adminGroupMembers(w http.ResponseWriter, r *http.Request, groupID string) {
	if groupID == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group id is required")
		return
	}
	members, err := s.store.GroupMembers(r.Context(), groupID)
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load users")
		return
	}
	writeJSON(w, http.StatusOK, members)
}

func (s *Server) adminSetGroupMembers(w http.ResponseWriter, r *http.Request, groupID string) {
	if groupID == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "group id is required")
		return
	}
	var req struct {
		UserIDs []string `json:"user_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return
	}
	for _, id := range req.UserIDs {
		if id == "" {
			writeErr(w, http.StatusBadRequest, "invalid_request", "user_ids must contain UUIDs")
			return
		}
	}
	current, err := s.groupByID(r.Context(), groupID)
	if err != nil {
		if errors.Is(err, store.ErrGroupNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
		} else {
			logSafeError("api store_error", err)
			writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		}
		return
	}
	if current.Source == "idp" {
		writeErr(w, http.StatusForbidden, "idp_group_readonly", "legacy IdP groups are read-only")
		return
	}
	if err := s.store.SetGroupMembers(r.Context(), groupID, req.UserIDs); err != nil {
		switch {
		case errors.Is(err, store.ErrGroupNotFound):
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
		case errors.Is(err, store.ErrUserNotFound):
			writeErr(w, http.StatusNotFound, "not_found", "user not found")
		default:
			logSafeError("api store_error", err)
			writeErr(w, http.StatusBadGateway, "store_error", "backend request failed")
		}
		return
	}
	// Membership changes who a rule applies to: re-apply every live peer's
	// firewall now, otherwise a user removed from a group keeps the access
	// until they reconnect or the session ends.
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "group.members.set", groupID, map[string]any{"user_ids": req.UserIDs})
	body := withReconcileWarning(map[string]any{"status": "updated"}, failed)
	writeJSON(w, http.StatusOK, auditWarning(body, auditOK, "group members update"))
}

// ---- admin: users ----

func (s *Server) adminGetUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, ok := adminPathID(r, "/admin/users/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "user id is required")
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		logSafeError("api store_error", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "backend request failed")
		return
	}
	for _, u := range users {
		if u.ID == id {
			writeJSON(w, http.StatusOK, u)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "user not found")
}

func (s *Server) adminSetUserStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, ok := adminPathID(r, "/admin/users/")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "user id is required")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decode(r, &req); err != nil || (req.Status != "active" && req.Status != "disabled") {
		writeErr(w, http.StatusBadRequest, "invalid_request", "status must be active or disabled")
		return
	}
	atomicStore, ok := s.store.(userStatusStore)
	if !ok {
		log.Printf("admin user status update unavailable: atomic status store not configured")
		writeErr(w, http.StatusServiceUnavailable, "store_error", "could not update user status safely")
		return
	}
	disabledSessions, err := atomicStore.SetUserStatusAndRevokeSessions(r.Context(), id, req.Status)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "user not found")
		} else {
			log.Printf("admin user status update failed: %s", safeErrorCode(err))
			writeErr(w, http.StatusBadGateway, "store_error", "could not update user status")
		}
		return
	}
	revoked := 0
	cleanupFailed := 0
	if req.Status == "disabled" {
		for _, session := range disabledSessions {
			if err := s.cleanupSessionPeer(r.Context(), session.ID); err != nil {
				log.Printf("admin user disable peer cleanup failed: %s", safeErrorCode(err))
				cleanupFailed++
			}
			revoked++
		}
	}
	failed := s.reconcileFirewalls(r.Context())
	auditOK := s.adminAuditEvent(r, "user.status", id, map[string]any{
		"status": req.Status, "sessions_revoked": revoked,
	})
	body := withReconcileWarning(map[string]any{"id": id, "status": req.Status, "sessions_revoked": revoked}, failed)
	if cleanupFailed > 0 {
		body = mergeWarnings(body, fmt.Sprintf("user status committed; peer cleanup failed for %d session(s), cleanup will be retried", cleanupFailed))
	}
	body = auditWarning(body, auditOK, "user status change")
	writeJSON(w, http.StatusOK, body)
}
