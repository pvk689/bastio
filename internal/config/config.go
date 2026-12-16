// Package config loads and validates server/agent configuration.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the full configuration consumed by bastiod.
type Config struct {
	Server      ServerConfig      `yaml:"server"`
	Database    DatabaseConfig    `yaml:"database"`
	Redis       RedisConfig       `yaml:"redis"`
	OIDC        OIDCConfig        `yaml:"oidc"`
	WireGuard   WireGuardConfig   `yaml:"wireguard"`
	Policy      PolicyConfig      `yaml:"policy"`
	Admin       AdminConfig       `yaml:"admin"`
	Gateway     GatewayConfig     `yaml:"gateway"`
	Maintenance MaintenanceConfig `yaml:"maintenance"`
	Monitoring  MonitoringConfig  `yaml:"monitoring"`
}

// MonitoringConfig enables a separate, loopback-only Prometheus endpoint.
type MonitoringConfig struct {
	Addr string `yaml:"addr"`
}

// MaintenanceConfig controls background cleanup. The interval is tunable so
// end-to-end tests can exercise expiry without waiting a full minute.
type MaintenanceConfig struct {
	ReaperInterval time.Duration `yaml:"reaper_interval"`
}

type ServerConfig struct {
	Addr                  string `yaml:"addr"`
	PublicURL             string `yaml:"public_url"`
	TLSCert               string `yaml:"tls_cert"`
	TLSKey                string `yaml:"tls_key"`
	TLSTerminatedUpstream bool   `yaml:"tls_terminated_upstream"`
	DevMode               bool   `yaml:"dev_mode"`
	// EmbeddedDataplane=false (BASTIO_EMBEDDED_DATAPLANE=0) runs bastiod as a pure
	// control plane: no WireGuard interface/nftables in this process, every
	// profile must come from a remote bastiogw gateway. Unlike DevMode it keeps
	// ValidateProduction active, so it is the production setting for the
	// unprivileged Docker install.
	EmbeddedDataplane bool `yaml:"embedded_dataplane"`
	// TrustedProxies lists the reverse proxies (CIDRs or bare IPs) whose
	// X-Forwarded-For / X-Real-IP headers are believed when rate limiting by
	// client address (BASTIO_TRUSTED_PROXIES, comma separated). Behind nginx
	// without it every client shares the proxy's address and one host can
	// exhaust the limit for the whole organisation; with it unset the headers
	// are ignored, so a direct client cannot spoof its way past the limit.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// AdminConfig guards the administrative API with an admin JWT minted after an
// OIDC login. JWTSecret must be shared by every bastiod replica so a token
// minted on one replica verifies on another; Emails is the operator-managed
// allowlist of Google accounts that may obtain admin tokens (there is no IdP
// group that grants admin any more).
type AdminConfig struct {
	JWTSecret string        `yaml:"jwt_secret"`
	Emails    []string      `yaml:"emails"`
	TTL       time.Duration `yaml:"ttl"`
}

// GatewayConfig controls remote gateway selection and agent bootstrap.
type GatewayConfig struct {
	Region         string        `yaml:"region"`
	StaleAfter     time.Duration `yaml:"stale_after"`
	BootstrapToken string        `yaml:"bootstrap_token"`
}

type DatabaseConfig struct {
	URL            string        `yaml:"url"`
	MaxConns       int32         `yaml:"max_conns"`
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	// AllowWeakPassword (BASTIO_ALLOW_WEAK_DB_PASSWORD=1) lets production
	// validation accept a well-known database password. It exists for
	// throwaway databases on a private network, such as the data-plane E2E.
	AllowWeakPassword bool `yaml:"allow_weak_password"`
}

type RedisConfig struct {
	Addr     string `yaml:"addr"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
}

// OIDCConfig is a standard OIDC authorization-code client. Google is the
// default provider; the issuer stays configurable so the fake IdP of the E2E
// suite can drive the same code path.
type OIDCConfig struct {
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	Scopes       []string `yaml:"scopes"`
	// AllowInsecureIssuer (BASTIO_OIDC_ALLOW_INSECURE_ISSUER=1) lets production
	// use an http:// issuer, but only when its host is not public (loopback,
	// private address, or a single-label/.internal/.local name such as a docker
	// service). The ID token decides the user identity, so an issuer reachable
	// in cleartext over the internet would let anyone on the path forge it.
	AllowInsecureIssuer bool `yaml:"allow_insecure_issuer"`
}

// DefaultOIDCScopes is the minimum claim set for identity: sub, email, name.
var DefaultOIDCScopes = []string{"openid", "email", "profile"}

// IsAdminEmail reports whether email is in the admin allowlist. The comparison
// is case-insensitive because Google addresses are too.
func (c AdminConfig) IsAdminEmail(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	for _, want := range c.Emails {
		if strings.ToLower(strings.TrimSpace(want)) == email {
			return true
		}
	}
	return false
}

type WireGuardConfig struct {
	Interface string `yaml:"interface"`
	Endpoint  string `yaml:"endpoint"`
	Subnet    string `yaml:"subnet"`
	DNS       string `yaml:"dns"`
	MTU       int    `yaml:"mtu"`
	KeyFile   string `yaml:"key_file"`
}

type PolicyConfig struct {
	DefaultAction string        `yaml:"default_action"`
	SessionTTL    time.Duration `yaml:"session_ttl"`
	RefreshTTL    time.Duration `yaml:"refresh_ttl"`
}

// Default returns development-friendly defaults. Secrets are intentionally empty.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Addr:              ":8080",
			PublicURL:         "https://bastio.example.com",
			EmbeddedDataplane: true,
		},
		Database: DatabaseConfig{
			URL:            "postgres://bastio:bastio@localhost:5432/bastio?sslmode=disable",
			MaxConns:       10,
			ConnectTimeout: 5 * time.Second,
		},
		Redis: RedisConfig{
			Addr: "localhost:6379",
		},
		OIDC: OIDCConfig{
			Issuer: "https://accounts.google.com",
			Scopes: append([]string(nil), DefaultOIDCScopes...),
		},
		WireGuard: WireGuardConfig{
			Interface: "wg0",
			Endpoint:  "bastio.example.com:51820",
			Subnet:    "10.42.0.0/24",
			DNS:       "10.42.0.1",
			MTU:       1420,
			KeyFile:   "wg0.key",
		},
		Policy: PolicyConfig{
			DefaultAction: "deny",
			SessionTTL:    8 * time.Hour,
			RefreshTTL:    30 * 24 * time.Hour,
		},
		Gateway: GatewayConfig{
			Region:     "default",
			StaleAfter: 2 * time.Minute,
		},
		Admin: AdminConfig{
			TTL: time.Hour,
		},
		Maintenance: MaintenanceConfig{
			ReaperInterval: time.Minute,
		},
	}
}

// Load reads an optional YAML file and then applies BASTIO_* environment overrides.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	applyEnv(&cfg)
	return cfg, nil
}

func applyEnv(cfg *Config) {
	setStr(&cfg.Server.Addr, "BASTIO_SERVER_ADDR")
	setStr(&cfg.Server.PublicURL, "BASTIO_SERVER_PUBLIC_URL")
	setStr(&cfg.Server.TLSCert, "BASTIO_TLS_CERT")
	setStr(&cfg.Server.TLSKey, "BASTIO_TLS_KEY")
	if v, ok := os.LookupEnv("BASTIO_TLS_UPSTREAM"); ok && (v == "1" || strings.EqualFold(v, "true")) {
		cfg.Server.TLSTerminatedUpstream = true
	}
	if v, ok := os.LookupEnv("BASTIO_DEV_MODE"); ok && (v == "1" || strings.EqualFold(v, "true")) {
		cfg.Server.DevMode = true
	}
	if v, ok := os.LookupEnv("BASTIO_EMBEDDED_DATAPLANE"); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "0", "false", "no", "off":
			cfg.Server.EmbeddedDataplane = false
		case "1", "true", "yes", "on":
			cfg.Server.EmbeddedDataplane = true
		}
	}
	if v := os.Getenv("BASTIO_TRUSTED_PROXIES"); v != "" {
		cfg.Server.TrustedProxies = splitList(v)
	}
	if v, ok := os.LookupEnv("BASTIO_ALLOW_WEAK_DB_PASSWORD"); ok && (v == "1" || strings.EqualFold(v, "true")) {
		cfg.Database.AllowWeakPassword = true
	}
	if v, ok := os.LookupEnv("BASTIO_OIDC_ALLOW_INSECURE_ISSUER"); ok && (v == "1" || strings.EqualFold(v, "true")) {
		cfg.OIDC.AllowInsecureIssuer = true
	}
	setStr(&cfg.Admin.JWTSecret, "BASTIO_ADMIN_JWT_SECRET")
	if v := os.Getenv("BASTIO_ADMIN_EMAILS"); v != "" {
		cfg.Admin.Emails = splitList(v)
	}
	setDuration(&cfg.Admin.TTL, "BASTIO_ADMIN_TTL")
	setStr(&cfg.Gateway.Region, "BASTIO_GATEWAY_REGION")
	setStr(&cfg.Gateway.BootstrapToken, "BASTIO_GATEWAY_BOOTSTRAP_TOKEN")
	setDuration(&cfg.Gateway.StaleAfter, "BASTIO_GATEWAY_STALE_AFTER")
	setDuration(&cfg.Maintenance.ReaperInterval, "BASTIO_REAPER_INTERVAL")
	setStr(&cfg.Monitoring.Addr, "BASTIO_METRICS_ADDR")

	setStr(&cfg.Database.URL, "BASTIO_DATABASE_URL")
	setInt32(&cfg.Database.MaxConns, "BASTIO_DB_MAX_CONNS")

	setStr(&cfg.Redis.Addr, "BASTIO_REDIS_ADDR")
	setStr(&cfg.Redis.Password, "BASTIO_REDIS_PASSWORD")
	setInt(&cfg.Redis.DB, "BASTIO_REDIS_DB")

	setStr(&cfg.OIDC.Issuer, "BASTIO_OIDC_ISSUER")
	setStr(&cfg.OIDC.ClientID, "BASTIO_OIDC_CLIENT_ID")
	setStr(&cfg.OIDC.ClientSecret, "BASTIO_OIDC_CLIENT_SECRET")
	// BASTIO_OIDC_SCOPES accepts the space-separated form of the OAuth scope
	// parameter as well as a comma-separated list.
	if v := os.Getenv("BASTIO_OIDC_SCOPES"); strings.TrimSpace(v) != "" {
		cfg.OIDC.Scopes = splitScopes(v)
	}

	setStr(&cfg.WireGuard.Interface, "BASTIO_WG_INTERFACE")
	setStr(&cfg.WireGuard.Endpoint, "BASTIO_WG_ENDPOINT")
	setStr(&cfg.WireGuard.Subnet, "BASTIO_WG_SUBNET")
	setInt(&cfg.WireGuard.MTU, "BASTIO_WG_MTU")
	setStr(&cfg.WireGuard.KeyFile, "BASTIO_WG_KEY_FILE")

	setDuration(&cfg.Policy.SessionTTL, "BASTIO_SESSION_TTL")
	setDuration(&cfg.Policy.RefreshTTL, "BASTIO_REFRESH_TTL")
}

// Validate checks the invariants that bastiod needs before touching any resource.
func (c Config) Validate() error {
	if c.Server.Addr == "" {
		return fmt.Errorf("server.addr is empty")
	}
	if _, _, err := net.SplitHostPort(c.Server.Addr); err != nil {
		return fmt.Errorf("server.addr %q: %w", c.Server.Addr, err)
	}
	if c.Monitoring.Addr != "" {
		host, port, err := net.SplitHostPort(c.Monitoring.Addr)
		if err != nil {
			return fmt.Errorf("monitoring.addr %q: %w", c.Monitoring.Addr, err)
		}
		ip, err := netip.ParseAddr(host)
		p, portErr := strconv.Atoi(port)
		if err != nil || !ip.IsLoopback() || portErr != nil || p < 1 || p > 65535 {
			return fmt.Errorf("monitoring.addr must be a loopback IP and valid TCP port")
		}
	}
	if c.Database.URL == "" {
		return fmt.Errorf("database.url is empty")
	}
	if c.Redis.Addr == "" {
		return fmt.Errorf("redis.addr is empty")
	}
	if c.OIDC.Issuer == "" {
		return fmt.Errorf("oidc.issuer is required")
	}
	if _, _, err := net.ParseCIDR(c.WireGuard.Subnet); err != nil {
		return fmt.Errorf("wireguard.subnet %q is not a CIDR: %w", c.WireGuard.Subnet, err)
	}
	if c.Policy.DefaultAction != "allow" && c.Policy.DefaultAction != "deny" {
		return fmt.Errorf("policy.default_action must be allow or deny, got %q", c.Policy.DefaultAction)
	}
	if c.Policy.SessionTTL <= 0 || c.Policy.RefreshTTL <= 0 {
		return fmt.Errorf("policy session_ttl and refresh_ttl must be positive")
	}
	if c.Policy.SessionTTL > c.Policy.RefreshTTL {
		return fmt.Errorf("policy.session_ttl cannot exceed policy.refresh_ttl")
	}
	if c.Admin.TTL <= 0 {
		return fmt.Errorf("admin.ttl must be positive")
	}
	for _, email := range c.Admin.Emails {
		if !validEmail(email) {
			return fmt.Errorf("admin.emails: %q is not an email address", email)
		}
	}
	if c.Admin.TTL > MaxAdminTTL {
		return fmt.Errorf("admin.ttl %s exceeds the maximum of %s: an admin JWT is a bearer credential for the whole admin API", c.Admin.TTL, MaxAdminTTL)
	}
	if _, err := ParseTrustedProxies(c.Server.TrustedProxies); err != nil {
		return fmt.Errorf("server.trusted_proxies: %w", err)
	}
	return nil
}

// MaxAdminTTL bounds the lifetime of an admin JWT.
const MaxAdminTTL = 12 * time.Hour

// minBootstrapTokenLen is the minimum length of a non-empty gateway bootstrap
// token. The token is one secret shared by the whole gateway fleet and
// /gateway/register accepts it from the network.
const minBootstrapTokenLen = 32

// splitScopes accepts both "openid email profile" (the OAuth scope syntax) and
// "openid,email,profile".
func splitScopes(v string) []string {
	return splitList(strings.ReplaceAll(v, " ", ","))
}

func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ParseTrustedProxies turns CIDRs or bare IPs into prefixes.
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR or IP address", item)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

// privateHost reports whether host is something that is not reachable from
// the public internet by name or address: loopback, link-local, RFC 1918/ULA,
// a single-label name (docker service, /etc/hosts alias) or a name under a
// local-only suffix.
func privateHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".internal", ".local", ".lan", ".localhost", ".svc", ".cluster.local"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// checkOIDCURL requires https, except for non-public hosts when the operator
// opted in with AllowInsecureIssuer.
func (c Config) checkOIDCURL(name, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s %q is not a valid URL", name, raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && c.OIDC.AllowInsecureIssuer && privateHost(u.Hostname()) {
		return nil
	}
	if u.Scheme == "http" && c.OIDC.AllowInsecureIssuer {
		return fmt.Errorf("%s %q: BASTIO_OIDC_ALLOW_INSECURE_ISSUER only permits http for non-public hosts (loopback, private address, single-label name)", name, raw)
	}
	return fmt.Errorf("%s %q must use https in production (an http issuer exposes the claims that decide group and admin membership); "+
		"for an internal-only IdP on a non-public host set BASTIO_OIDC_ALLOW_INSECURE_ISSUER=1", name, raw)
}

var weakBootstrapTokens = map[string]bool{
	"gw-bootstrap": true, "bootstrap": true, "change-me": true, "changeme": true, "secret": true,
}

// DevAdminJWTSecret is the fixed HS256 key used by dev/E2E replicas so they
// can verify each other's admin JWTs. It is deliberately rejected outside dev
// mode: anyone who knows it could forge a token for the whole admin API.
const DevAdminJWTSecret = "dev-admin-jwt-secret-shared-across-dev-replicas"

// strongAdminJWTSecret rejects empty, short and well-known HS256 keys. Admin
// JWTs are bearer credentials for the whole admin API, so a guessable secret
// would be equivalent to the old shared-token behaviour.
func strongAdminJWTSecret(secret string) bool {
	s := strings.ToLower(strings.TrimSpace(secret))
	if len(s) < 16 {
		return false
	}
	switch s {
	case "dev-admin", "dev-admin-jwt-secret", DevAdminJWTSecret, "admin", "change-me", "secret":
		return false
	}
	return true
}

var weakDBPasswords = map[string]bool{
	"": true, "bastio": true, "postgres": true, "password": true, "admin": true, "root": true,
	"secret": true, "change-me": true, "changeme": true, "dev": true, "test": true, "123456": true,
}

// dsnPassword extracts the password from a postgres:// URL or a key=value DSN.
// ok is false when the DSN cannot be parsed.
func dsnPassword(dsn string) (pw string, ok bool) {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", false
		}
		if u.User != nil {
			pw, _ = u.User.Password()
		}
		if q := u.Query().Get("password"); q != "" {
			pw = q
		}
		return pw, true
	}
	for _, f := range strings.Fields(dsn) {
		if v, found := strings.CutPrefix(f, "password="); found {
			pw = strings.Trim(v, `'"`)
		}
	}
	return pw, true
}

// weakDatabasePassword reports whether the DSN carries an empty or well-known
// password, such as the bastio:bastio pair of the dev compose file.
func weakDatabasePassword(dsn string) bool {
	pw, ok := dsnPassword(dsn)
	return !ok || weakDBPasswords[strings.ToLower(pw)]
}

// ValidateProduction fails closed on configs that would ship tokens in
// cleartext or expose the admin API with a well-known secret. Dev mode is
// exempt: it is meant for localhost/E2E with fake data plane and no TLS.
func (c Config) ValidateProduction() error {
	if c.Server.DevMode {
		return nil
	}
	u, err := url.Parse(c.Server.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("server.public_url must be an https URL in production")
	}
	if c.Server.TLSCert == "" || c.Server.TLSKey == "" {
		if !c.Server.TLSTerminatedUpstream {
			return fmt.Errorf("production requires TLS: set server.tls_cert/tls_key or BASTIO_TLS_UPSTREAM=1 for a trusted TLS-terminating proxy")
		}
	}
	if !strongAdminJWTSecret(c.Admin.JWTSecret) {
		return fmt.Errorf("set a strong BASTIO_ADMIN_JWT_SECRET before running without dev mode")
	}
	if !c.Database.AllowWeakPassword && weakDatabasePassword(c.Database.URL) {
		return fmt.Errorf("the database password is empty or a well-known value: set a strong password in BASTIO_DATABASE_URL " +
			"(or BASTIO_ALLOW_WEAK_DB_PASSWORD=1 for a throwaway database on a private network)")
	}
	if err := c.checkOIDCURL("oidc.issuer", c.OIDC.Issuer); err != nil {
		return err
	}
	if strings.TrimSpace(c.OIDC.ClientSecret) == "" {
		return fmt.Errorf("oidc.client_secret is required: Google only issues ID tokens to a confidential web client")
	}
	if len(c.Admin.Emails) == 0 {
		return fmt.Errorf("admin.emails is empty: set BASTIO_ADMIN_EMAILS so at least one operator can sign in to /ui/")
	}
	if t := c.Gateway.BootstrapToken; t != "" {
		if len(t) < minBootstrapTokenLen || weakBootstrapTokens[strings.ToLower(t)] {
			return fmt.Errorf("BASTIO_GATEWAY_BOOTSTRAP_TOKEN must be at least %d characters and not a well-known value (openssl rand -hex 32); "+
				"it is accepted from the network by /gateway/register", minBootstrapTokenLen)
		}
	}
	return nil
}

// validEmail is a deliberately small check: one @, no spaces, a dot in the
// domain. It only guards against typos in an operator allowlist, not against
// every RFC 5322 form.
func validEmail(email string) bool {
	email = strings.TrimSpace(email)
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return false
	}
	local, domain := email[:at], email[at+1:]
	if strings.ContainsAny(email, " \t\r\n") || !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	return local != ""
}

func setStr(dst *string, key string) {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		*dst = v
	}
}

func setInt(dst *int, key string) {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(v); err == nil {
			*dst = n
		}
	}
}

func setInt32(dst *int32, key string) {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(v); err == nil {
			*dst = int32(n)
		}
	}
}

func setDuration(dst *time.Duration, key string) {
	if v, ok := os.LookupEnv(key); ok {
		if d, err := time.ParseDuration(v); err == nil {
			*dst = d
		}
	}
}
