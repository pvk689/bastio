package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// Admin JWTs are short-lived bearer credentials for the /admin/* API. They are
// minted only after an OIDC device-flow login whose user belongs to an IdP
// group named by AdminConfig.Group. HS256 is implemented with the standard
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

// parseAdminJWT verifies the signature, issuer, audience and expiry. An empty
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

// adminLogin exchanges a valid opaque Bastio access token for a short-lived
// admin JWT. The token is checked through auth.Validate (so revoked and
// rotated tokens are rejected) and the user must belong to the configured
// IdP-sourced admin group. The upstream IdP token is never returned.
func (s *Server) adminLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decode(r, &req); err != nil || req.Token == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	id, err := s.auth.Validate(r.Context(), req.Token)
	if err != nil || id == nil || id.UserID == "" {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	// A disabled user can still complete a device flow and get an access
	// token. Never turn that token into an admin credential.
	status, err := s.store.UserStatus(r.Context(), id.UserID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "store_error", "user status lookup failed")
		return
	}
	if status != "active" {
		writeErr(w, http.StatusForbidden, "user_disabled", "user is disabled")
		return
	}
	allowed, err := s.store.UserHasIdPGroup(r.Context(), id.UserID, s.cfg.Admin.Group)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "store_error", "admin group lookup failed")
		return
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "admin_forbidden", "user is not an admin")
		return
	}
	tok, expiresIn, err := mintAdminJWT(s.cfg.Admin.JWTSecret, s.cfg.Admin.TTL, id.UserID, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "admin_error", "could not mint admin token")
		return
	}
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
	if err != nil || status != "active" {
		writeErr(w, http.StatusForbidden, "user_disabled", "admin user is disabled")
		return false
	}
	// Admin rights are decided by CURRENT membership of the IdP-sourced admin
	// group, not only at login: removing someone from bastio-admins must cut their
	// JWT off at once instead of letting it run to its expiry.
	allowed, err := s.store.UserHasIdPGroup(r.Context(), claims.Sub, s.cfg.Admin.Group)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "store_error", "admin group lookup failed")
		return false
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "admin_forbidden", "user is no longer an admin")
		return false
	}
	*r = *r.WithContext(withAdminActor(r.Context(), claims.Sub))
	return true
}

// adminAuditEvent records an admin mutation with the real JWT subject as
// actor_id. Metadata keeps the same fields as before plus via=admin_jwt.
func (s *Server) adminAuditEvent(r *http.Request, action, target string, metadata map[string]any) {
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["via"] = "admin_jwt"
	var actor *string
	if userID, ok := adminActorFrom(r.Context()); ok {
		actor = &userID
	}
	if err := s.store.RecordAudit(r.Context(), actor, action, target, metadata); err != nil {
		log.Printf("admin audit: %s %s: %v", action, target, err)
	}
}
