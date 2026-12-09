package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/pvk689/bastio/internal/config"
	"github.com/redis/go-redis/v9"
)

func TestRateLimitPerScopeAndIP(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Server{rdb: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	ctx := context.Background()

	for i := 0; i < rateLimits["login_start"].limit; i++ {
		if !s.allowRate(ctx, "login_start", "127.0.0.1") {
			t.Fatalf("request %d was limited too early", i+1)
		}
	}
	if s.allowRate(ctx, "login_start", "127.0.0.1") {
		t.Fatal("expected 429 threshold to be reached")
	}
	if !s.allowRate(ctx, "token", "127.0.0.1") {
		t.Fatal("a second endpoint must have its own counter")
	}
	if !s.allowRate(ctx, "login_start", "10.0.0.2") {
		t.Fatal("another client IP must have its own counter")
	}
}

func TestRateLimitMiddlewareReturns429(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Server{rdb: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	h := s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	for i := 0; i < rateLimits["login_start"].limit; i++ {
		s.allowRate(ctx, "login_start", "127.0.0.1")
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/google/start?context=cli", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
}

func trustedServer(t *testing.T, proxies ...string) *Server {
	t.Helper()
	prefixes, err := config.ParseTrustedProxies(proxies)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{trustedProxies: prefixes}
}

func reqFrom(remote string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/auth/google/start?context=cli", nil)
	r.RemoteAddr = remote
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

// behind a trusted proxy each real client has its own bucket.
func TestRateLimitTrustedProxyUsesRealIP(t *testing.T) {
	s := trustedServer(t, "172.18.0.0/16")
	a := s.clientIP(reqFrom("172.18.0.5:4000", map[string]string{"X-Forwarded-For": "203.0.113.7"}))
	b := s.clientIP(reqFrom("172.18.0.5:4000", map[string]string{"X-Forwarded-For": "198.51.100.9"}))
	if a != "203.0.113.7" || b != "198.51.100.9" || a == b {
		t.Fatalf("keys behind the proxy = %q, %q; want the two real client addresses", a, b)
	}
	// A client-supplied left part must not matter: the right-most entry that is
	// not a trusted proxy is what the proxy itself observed.
	got := s.clientIP(reqFrom("172.18.0.5:4000", map[string]string{
		"X-Forwarded-For": "1.2.3.4, 203.0.113.7, 172.18.0.9"}))
	if got != "203.0.113.7" {
		t.Fatalf("chain key = %q, want 203.0.113.7", got)
	}
	// Fallback to X-Real-IP, then to the proxy address itself.
	if got := s.clientIP(reqFrom("172.18.0.5:4000", map[string]string{"X-Real-IP": "203.0.113.8"})); got != "203.0.113.8" {
		t.Fatalf("X-Real-IP fallback = %q", got)
	}
	if got := s.clientIP(reqFrom("172.18.0.5:4000", nil)); got != "172.18.0.5" {
		t.Fatalf("no headers = %q, want the proxy address", got)
	}
}

// The header is attacker-controlled unless the TCP peer is a trusted proxy.
func TestRateLimitIgnoresXFFFromUntrustedPeer(t *testing.T) {
	s := trustedServer(t, "172.18.0.0/16")
	got := s.clientIP(reqFrom("203.0.113.50:5000", map[string]string{
		"X-Forwarded-For": "9.9.9.9", "X-Real-IP": "9.9.9.9"}))
	if got != "203.0.113.50" {
		t.Fatalf("a direct client picked its own key: %q", got)
	}
	none := &Server{} // no trusted proxies configured at all
	got = none.clientIP(reqFrom("172.18.0.5:4000", map[string]string{"X-Forwarded-For": "9.9.9.9"}))
	if got != "172.18.0.5" {
		t.Fatalf("with no trusted proxies the header must be ignored, got %q", got)
	}
}

func TestRateLimitIPv6Slash64(t *testing.T) {
	s := &Server{}
	a := s.clientIP(reqFrom("[2001:db8:1:2:aaaa::1]:4000", nil))
	b := s.clientIP(reqFrom("[2001:db8:1:2:bbbb::9]:4000", nil))
	c := s.clientIP(reqFrom("[2001:db8:1:3::1]:4000", nil))
	if a != b || a == c || a != "2001:db8:1:2::/64" {
		t.Fatalf("v6 keys = %q %q %q; one /64 must share a bucket", a, b, c)
	}
	if got := s.clientIP(reqFrom("[::ffff:192.0.2.1]:4000", nil)); got != "192.0.2.1" {
		t.Fatalf("v4-mapped = %q", got)
	}
}

func TestRateLimitGatewayRegisterAndLogout(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Server{rdb: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	h := s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, path := range []string{"/gateway/register", "/logout"} {
		scope := map[string]string{"/gateway/register": "gateway_register", "/logout": "logout"}[path]
		last := 0
		for i := 0; i <= rateLimits[scope].limit; i++ {
			r := httptest.NewRequest(http.MethodPost, path, nil)
			r.RemoteAddr = "203.0.113.5:1000"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			last = w.Code
		}
		if last != http.StatusTooManyRequests {
			t.Errorf("%s is not rate limited (last status %d)", path, last)
		}
	}
}

// Two clients behind the same proxy count separately end to end.
func TestRateLimitMiddlewareSeparatesClientsBehindProxy(t *testing.T) {
	mr := miniredis.RunT(t)
	s := trustedServer(t, "172.18.0.0/16")
	s.rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	h := s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	do := func(client string) int {
		r := reqFrom("172.18.0.5:4000", map[string]string{"X-Forwarded-For": client})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < rateLimits["login_start"].limit; i++ {
		do("203.0.113.7")
	}
	if code := do("203.0.113.7"); code != http.StatusTooManyRequests {
		t.Fatalf("the abusive client was not limited: %d", code)
	}
	if code := do("198.51.100.9"); code != http.StatusOK {
		t.Fatalf("another client behind the same proxy was limited too: %d", code)
	}
}
