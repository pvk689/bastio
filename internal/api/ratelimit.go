package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// rateLimitLua is a fixed-window counter in one Redis round-trip. The window
// starts with the first request and is reset by EXPIRE, so no client-side
// clock or state is needed and all control-plane replicas share the counter.
const rateLimitLua = `
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
if n > tonumber(ARGV[2]) then return 0 end
return 1
`

type rateLimit struct {
	limit  int
	window int // seconds
}

// Limits are per client IP and endpoint. The login endpoints write state to
// Redis and make the control plane contact the issuer/token endpoint, so they
// are the cheapest way to make bastiod do expensive work; /token is looser
// because refresh rotation is a normal client operation.
var rateLimits = map[string]rateLimit{
	"login_start":    {limit: 30, window: 60},
	"login_callback": {limit: 60, window: 60},
	"login_code":     {limit: 30, window: 60},
	"token":          {limit: 180, window: 60},
	"sessions":       {limit: 60, window: 60},
	"admin":          {limit: 300, window: 60},
	// /gateway/register accepts the shared bootstrap token from the network
	// and /logout revokes a presented token; neither may be hammered.
	"gateway_register": {limit: 30, window: 60},
	"logout":           {limit: 60, window: 60},
}

// SetTrustedProxies sets the reverse proxies whose forwarding headers are
// believed (BASTIO_TRUSTED_PROXIES). Invalid entries are rejected by
// config.Validate before this is called.
func (s *Server) SetTrustedProxies(prefixes []netip.Prefix) { s.trustedProxies = prefixes }

func (s *Server) isTrustedProxy(a netip.Addr) bool {
	for _, p := range s.trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rateKey canonicalises an address for use as a limiter key. An IPv6 client
// owns a whole /64, so keying on the /128 would let it rotate through
// addresses to escape the limit.
func rateKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

// requestIP resolves the client address using the same trusted-proxy rules as
// the limiter and returns the exact address (needed for the audit log).
func (s *Server) requestIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.isTrustedProxy(peer) {
		return peer.String()
	}
	var chain []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		chain = append(chain, strings.Split(v, ",")...)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			continue
		}
		if a = a.Unmap(); !s.isTrustedProxy(a) {
			return a.String()
		}
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		if a = a.Unmap(); !s.isTrustedProxy(a) {
			return a.String()
		}
	}
	return peer.String()
}

// clientIP is the address the limiter counts. Behind a reverse proxy
// RemoteAddr is the proxy for every client, so one abusive host would exhaust
// the shared bucket for the whole organisation; the real client is the
// right-most X-Forwarded-For entry that is not itself a trusted proxy. The
// header is believed ONLY when the TCP peer is a configured trusted proxy
// (BASTIO_TRUSTED_PROXIES): from anyone else it is client-controlled and would
// let a direct caller pick its own key.
func (s *Server) clientIP(r *http.Request) string {
	ip := s.requestIP(r)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return rateKey(a)
}

// allowRate returns false when the caller has exceeded the window. Redis
// errors fail open: the token/session paths already depend on Redis and will
// reject unauthenticated requests on their own.
func (s *Server) allowRate(ctx context.Context, scope, remoteAddr string) bool {
	if s.rdb == nil {
		return true
	}
	limit, ok := rateLimits[scope]
	if !ok {
		return true
	}
	key := "bastio:ratelimit:" + scope + ":" + remoteAddr
	n, err := s.rdb.Eval(ctx, rateLimitLua, []string{key}, limit.window, limit.limit).Int()
	if err != nil {
		return true
	}
	return n == 1
}

// rateLimitMiddleware wraps the mux only for endpoints where it matters. The
// client address comes from clientIP (forwarding headers only from trusted
// proxies).
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := ""
		switch {
		case r.URL.Path == "/auth/google/start":
			scope = "login_start"
		case r.URL.Path == "/auth/google/callback":
			scope = "login_callback"
		case r.Method == http.MethodPost && r.URL.Path == "/auth/login":
			scope = "login_code"
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			scope = "token"
		case r.Method == http.MethodPost && r.URL.Path == "/sessions":
			scope = "sessions"
		case r.Method == http.MethodPost && r.URL.Path == "/gateway/register":
			scope = "gateway_register"
		case r.Method == http.MethodPost && r.URL.Path == "/logout":
			scope = "logout"
		case strings.HasPrefix(r.URL.Path, "/admin/"):
			scope = "admin"
		}
		if scope != "" && !s.allowRate(r.Context(), scope, s.clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests; retry later")
			return
		}
		next.ServeHTTP(w, r)
	})
}
