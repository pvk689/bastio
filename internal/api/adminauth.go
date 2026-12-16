package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pvk689/bastio/internal/auth"
)

// Admin JWTs are short-lived bearer credentials for the /admin/* API. They are
// minted only after a Google login whose email is in the operator-managed
// AdminConfig.Emails allowlist. HS256 is implemented with the standard
// library on purpose: no new dependency is needed for a single symmetric
// issuer/verifier pair, and every replica shares AdminConfig.JWTSecret.
const (
	adminJWTIssuer   = "bastio-admin"
	adminJWTAudience = "bastio-admin-api"
)

var errInvalidAdminJWT = errors.New("invalid admin JWT")

type adminClaims struct {
	Sub string `json:"sub"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Iss string `json:"iss"`
	Aud string `json:"aud"`
}

// encodeAdminJWT signs claims as a compact HS256 JWT. It is kept separate from
// mintAdminJWT so tests can forge tokens with wrong iss/aud/exp.
func encodeAdminJWT(secret string, claims adminClaims) (string, error) {
	if secret == "" {
		return "", errors.New("admin JWT secret is empty")
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

// mintAdminJWT returns a signed token and its lifetime in seconds.
func mintAdminJWT(secret string, ttl time.Duration, subject string, now time.Time) (string, int, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	if subject == "" {
		return "", 0, errors.New("admin JWT subject is empty")
	}
	tok, err := encodeAdminJWT(secret, adminClaims{
		Sub: subject,
		Iat: now.Unix(),
		Exp: now.Add(ttl).Unix(),
		Iss: adminJWTIssuer,
		Aud: adminJWTAudience,
	})
	if err != nil {
		return "", 0, err
	}
	return tok, int(ttl / time.Second), nil
}

// parseAdminJWT verifies the signature, issuer, audience, issued-at and expiry. An empty
// secret fails closed so a misconfigured replica cannot accept arbitrary
// tokens. Signature comparison uses hmac.Equal (constant time).
func parseAdminJWT(secret, token string, now time.Time) (adminClaims, error) {
	var claims adminClaims
	if secret == "" {
		return claims, fmt.Errorf("%w: no secret configured", errInvalidAdminJWT)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, fmt.Errorf("%w: malformed token", errInvalidAdminJWT)
	}
	enc := base64.RawURLEncoding
	rawHeader, err := enc.DecodeString(parts[0])
	if err != nil {
		return claims, fmt.Errorf("%w: bad header", errInvalidAdminJWT)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil || header.Alg != "HS256" {
		return claims, fmt.Errorf("%w: unsupported algorithm", errInvalidAdminJWT)
	}
	rawClaims, err := enc.DecodeString(parts[1])
	if err != nil {
		return claims, fmt.Errorf("%w: bad claims", errInvalidAdminJWT)
	}
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		return claims, fmt.Errorf("%w: bad claims", errInvalidAdminJWT)
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return claims, fmt.Errorf("%w: bad signature", errInvalidAdminJWT)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(mac.Sum(nil), sig) {
		return claims, fmt.Errorf("%w: bad signature", errInvalidAdminJWT)
	}
	if claims.Iss != adminJWTIssuer || claims.Aud != adminJWTAudience {
		return claims, fmt.Errorf("%w: wrong issuer or audience", errInvalidAdminJWT)
	}
	if claims.Sub == "" {
		return claims, fmt.Errorf("%w: missing subject", errInvalidAdminJWT)
	}
	if claims.Exp <= now.Unix() {
		return claims, fmt.Errorf("%w: expired", errInvalidAdminJWT)
	}
	if claims.Iat <= 0 || claims.Iat > now.Unix() || claims.Iat >= claims.Exp {
		return claims, fmt.Errorf("%w: invalid issued-at", errInvalidAdminJWT)
	}
	return claims, nil
}

// adminActorContextKey carries the authenticated admin's user ID from
// requireAdmin to adminAuditEvent. It is unexported so handlers cannot spoof
// an actor by setting a context value of their own.
type adminActorContextKey struct{}

func withAdminActor(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, adminActorContextKey{}, userID)
}

func adminActorFrom(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(adminActorContextKey{}).(string)
	return userID, ok && userID != ""
}

// adminLogin exchanges a one-time UI login code for a short-lived admin JWT.
// The code is bound to context=ui by the OAuth callback, so a code the CLI
// would paste into a terminal cannot be replayed against the admin API. The
// user must be active and their (current) email must be in the allowlist.
// The upstream Google token is never returned or stored.
func (s *Server) adminLogin(w http.ResponseWriter, r *http.Request) {
	// Audit the final code exchange, not the earlier browser callback.
	var req struct {
		LoginCode string `json:"login_code"`
	}
	if err := decode(r, &req); err != nil || req.LoginCode == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "login_code is required")
		return
	}
	id, loginContext, err := s.auth.ConsumeLoginCode(r.Context(), req.LoginCode)
	contextValue := "unknown"
	// ConsumeLoginCode may return the verified identity and its bound context
	// alongside ErrUserDisabled. Trust that context only with a verified user;
	// never infer it from the submitted code or request fields.
	if id != nil && id.UserID != "" && (loginContext == auth.ContextUI || loginContext == auth.ContextCLI) {
		contextValue = string(loginContext)
	}
	audit := func(outcome, reason string, actorID *string) {
		if s.store == nil {
			return
		}
		if err := s.store.RecordAudit(r.Context(), actorID, "auth.login", "", map[string]any{
			"context": contextValue, "outcome": outcome, "reason": reason,
		}); err != nil {
			logSafeError("admin login audit", err)
		}
	}
	switch {
	case errors.Is(err, auth.ErrInvalidLoginCode):
		audit("failure", "invalid_code", nil)
		writeErr(w, http.StatusUnauthorized, "invalid_grant", "login code is invalid or expired")
		return
	case errors.Is(err, auth.ErrUserDisabled):
		var actorID *string
		if id != nil && id.UserID != "" {
			actorID = &id.UserID
		}
		audit("failure", "user_disabled", actorID)
		// A disabled user can still complete the OAuth flow and get a login
		// code. Never turn that code into an admin credential.
		writeErr(w, http.StatusForbidden, "user_disabled", "user is disabled")
		return
	case err != nil:
		audit("failure", "internal_error", nil)
		logSafeError("api: admin login", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not complete the admin login")
		return
	}
	if loginContext != auth.ContextUI {
		var actorID *string
		if id != nil && id.UserID != "" {
			actorID = &id.UserID
		}
		audit("failure", "wrong_context", actorID)
		writeErr(w, http.StatusForbidden, "admin_forbidden", "start the admin login from /ui/")
		return
	}
	if id == nil || id.UserID == "" || !s.cfg.Admin.IsAdminEmail(id.Email) {
		var actorID *string
		if id != nil && id.UserID != "" {
			actorID = &id.UserID
		}
		audit("failure", "not_admin", actorID)
		writeErr(w, http.StatusForbidden, "admin_forbidden", "user is not an admin")
		return
	}
	tok, expiresIn, err := mintAdminJWT(s.cfg.Admin.JWTSecret, s.cfg.Admin.TTL, id.UserID, time.Now())
	if err != nil {
		actorID := id.UserID
		audit("failure", "token_issue_failed", &actorID)
		writeErr(w, http.StatusInternalServerError, "admin_error", "could not mint admin token")
		return
	}
	actorID := id.UserID
	audit("success", "authenticated", &actorID)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"expires_in":   expiresIn,
		"user_id":      id.UserID,
		"email":        id.Email,
	})
}

// requireAdmin verifies the admin JWT on every /admin/* handler (except
// /admin/login) and stores its subject in the request context for auditing.
// There is no shared-token fallback.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	tok, err := s.bearer(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
		return false
	}
	claims, err := parseAdminJWT(s.cfg.Admin.JWTSecret, tok, time.Now())
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
		return false
	}
	// A JWT minted before an admin was disabled stays cryptographically valid
	// for its whole TTL. Enforce the current account status on every request.
	status, err := s.store.UserStatus(r.Context(), claims.Sub)
	if err != nil {
		logSafeError("admin status lookup failed", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not verify admin status")
		return false
	}
	if status != "active" {
		writeErr(w, http.StatusForbidden, "user_disabled", "admin user is disabled")
		return false
	}
	// Admin rights are decided by the CURRENT email allowlist, not only at
	// login: removing someone from BASTIO_ADMIN_EMAILS must cut their JWT off
	// at once instead of letting it run to its expiry.
	email, err := s.store.UserEmail(r.Context(), claims.Sub)
	if err != nil {
		logSafeError("admin email lookup failed", err)
		writeErr(w, http.StatusBadGateway, "store_error", "could not verify admin access")
		return false
	}
	if !s.cfg.Admin.IsAdminEmail(email) {
		writeErr(w, http.StatusForbidden, "admin_forbidden", "user is no longer an admin")
		return false
	}
	*r = *r.WithContext(withAdminActor(r.Context(), claims.Sub))
	return true
}

const maxAuditUserAgent = 256

// auditRequestMeta captures the request source for audit events without ever
// storing credentials. It is safe to reuse for both admin and session events.
func (s *Server) auditRequestMeta(r *http.Request) map[string]any {
	meta := map[string]any{}
	if ip := s.requestIP(r); ip != "" {
		meta["source_ip"] = ip
	}
	if ua := strings.TrimSpace(r.Header.Get("User-Agent")); ua != "" {
		runes := []rune(ua)
		if len(runes) > maxAuditUserAgent {
			ua = string(runes[:maxAuditUserAgent]) + "…"
		}
		meta["user_agent"] = ua
	}
	return meta
}

// adminAuditEvent records an admin mutation with the real JWT subject as
// actor_id. Metadata keeps the same fields as before plus via=admin_jwt and
// the request source (source_ip, user_agent) when available.
func (s *Server) adminAuditEvent(r *http.Request, action, target string, metadata map[string]any) bool {
	if err := s.recordAdminAuditEvent(r, action, target, metadata); err != nil {
		logSafeError("admin audit action="+action, err)
		return false
	}
	return true
}

func (s *Server) recordAdminAuditEvent(r *http.Request, action, target string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["via"] = "admin_jwt"
	for k, v := range s.auditRequestMeta(r) {
		if _, exists := metadata[k]; !exists {
			metadata[k] = v
		}
	}
	var actor *string
	if userID, ok := adminActorFrom(r.Context()); ok {
		actor = &userID
	}
	return s.store.RecordAudit(r.Context(), actor, action, target, metadata)
}
