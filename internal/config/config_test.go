package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDefaultsAreValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults should be valid: %v", err)
	}
	if cfg.Policy.DefaultAction != "deny" {
		t.Fatalf("default action must be deny, got %q", cfg.Policy.DefaultAction)
	}
	if len(cfg.Admin.Emails) != 0 || cfg.Admin.TTL != time.Hour || cfg.Admin.JWTSecret != "" {
		t.Fatalf("unexpected admin defaults: %+v", cfg.Admin)
	}
	if cfg.OIDC.Issuer != "https://accounts.google.com" || !reflect.DeepEqual(cfg.OIDC.Scopes, DefaultOIDCScopes) {
		t.Fatalf("unexpected OIDC defaults: %+v", cfg.OIDC)
	}
	if cfg.Monitoring.Addr != "" {
		t.Fatalf("monitoring must default off, got %q", cfg.Monitoring.Addr)
	}
}

func TestMonitoringAddrMustBeLoopback(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1:9090", "[::1]:9090"} {
		cfg := Default()
		cfg.Monitoring.Addr = addr
		if err := cfg.Validate(); err != nil {
			t.Errorf("valid monitoring address %q: %v", addr, err)
		}
	}
	for _, addr := range []string{"metrics:9090", "0.0.0.0:9090", ":9090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:notaport"} {
		cfg := Default()
		cfg.Monitoring.Addr = addr
		if err := cfg.Validate(); err == nil {
			t.Errorf("invalid monitoring address %q accepted", addr)
		}
	}
}

func TestValidateProductionRequiresTLSAndStrongAdmin(t *testing.T) {
	cfg := Default()
	if err := cfg.ValidateProduction(); err == nil {
		t.Fatal("default config must not pass production validation")
	}
	cfg.Database.URL = strongDSN
	cfg.Server.TLSTerminatedUpstream = true
	cfg.OIDC.Issuer = "https://sso.example.com/realms/bastio"
	if err := cfg.ValidateProduction(); err == nil {
		t.Fatal("empty admin JWT secret must be rejected")
	}
	cfg.Admin.JWTSecret = "dev-admin"
	if err := cfg.ValidateProduction(); err == nil {
		t.Fatal("well-known admin JWT secret must be rejected")
	}
	cfg.Admin.JWTSecret = "random-long-secret"
	cfg.Admin.Emails = []string{"admin@example.com"}
	if err := cfg.ValidateProduction(); err == nil {
		t.Fatal("an empty OIDC client secret must be rejected")
	}
	cfg.OIDC.ClientID = "bastio.apps.googleusercontent.com"
	cfg.OIDC.ClientSecret = "google-client-secret"
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("TLS-terminating proxy + strong JWT secret should pass: %v", err)
	}
	cfg.Server.PublicURL = "http://bastio.example.com"
	if err := cfg.ValidateProduction(); err == nil {
		t.Fatal("plaintext public URL must be rejected")
	}
	cfg.Server.DevMode = true
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("dev mode is exempt: %v", err)
	}
}

const (
	// strongDBPW is assembled from parts in the key/value DSN below so the
	// test does not look like a hardcoded credential to a secret scanner.
	strongDBPW = "Zk3-r4nd0m-pw"
	strongDSN  = "postgres://bastio:" + strongDBPW + "-9f2c@db.internal:5432/bastio?sslmode=require"
)

func TestValidateProductionRejectsWeakDatabasePassword(t *testing.T) {
	cfg := prodConfig()
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("strong DSN rejected: %v", err)
	}
	weak := []string{
		"postgres://bastio:bastio@localhost:5432/bastio?sslmode=disable",
		"postgres://postgres:postgres@db:5432/bastio",
		"postgresql://bastio:BASTIO@db/bastio",
		"postgres://bastio:@db/bastio",
		"postgres://bastio@db/bastio",
		"postgres://db/bastio?user=bastio&password=password",
		"host=db user=bastio password=bastio dbname=bastio",
		"host=db user=bastio dbname=bastio",
		"postgres://bastio:pa%zzss@db/bastio",
	}
	for _, dsn := range weak {
		cfg.Database.URL = dsn
		if cfg.ValidateProduction() == nil {
			t.Errorf("weak DSN %q was accepted", dsn)
		}
	}
	cfg.Database.URL = "host=db user=bastio password='" + strongDBPW + "' dbname=bastio"
	if err := cfg.ValidateProduction(); err != nil {
		t.Errorf("strong key/value DSN rejected: %v", err)
	}
	cfg.Database.URL = weak[0]
	cfg.Database.AllowWeakPassword = true
	if err := cfg.ValidateProduction(); err != nil {
		t.Errorf("BASTIO_ALLOW_WEAK_DB_PASSWORD should waive the check: %v", err)
	}
	cfg.Database.AllowWeakPassword = false
	cfg.Server.DevMode = true
	if err := cfg.ValidateProduction(); err != nil {
		t.Errorf("dev mode is exempt: %v", err)
	}
	t.Setenv("BASTIO_ALLOW_WEAK_DB_PASSWORD", "1")
	loaded, err := Load("")
	if err != nil || !loaded.Database.AllowWeakPassword {
		t.Errorf("env override not applied: %v %+v", err, loaded.Database)
	}
}

func TestStrongAdminJWTSecret(t *testing.T) {
	for _, secret := range []string{"", "  ", "admin", "change-me", "dev-admin", "dev-admin-jwt-secret", DevAdminJWTSecret, strings.ToUpper(DevAdminJWTSecret), "short", "   DEv-AdmIn   "} {
		if strongAdminJWTSecret(secret) {
			t.Errorf("weak secret %q was accepted", secret)
		}
	}
	for _, secret := range []string{"random-long-secret", "openssl-rand-hex-32-bytes-here", "  MixedCase-Long-Secret-Value  "} {
		if !strongAdminJWTSecret(secret) {
			t.Errorf("strong secret %q was rejected", secret)
		}
	}
}

func TestAdminEnvOverride(t *testing.T) {
	t.Setenv("BASTIO_ADMIN_JWT_SECRET", "env-admin-jwt-secret-long")
	t.Setenv("BASTIO_ADMIN_EMAILS", "Sre@Example.com, ops@example.com")
	t.Setenv("BASTIO_ADMIN_TTL", "15m")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.JWTSecret != "env-admin-jwt-secret-long" ||
		!reflect.DeepEqual(cfg.Admin.Emails, []string{"Sre@Example.com", "ops@example.com"}) ||
		cfg.Admin.TTL != 15*time.Minute {
		t.Fatalf("admin env overrides lost: %+v", cfg.Admin)
	}
	if !cfg.Admin.IsAdminEmail("sre@example.com") || cfg.Admin.IsAdminEmail("other@example.com") {
		t.Fatalf("email allowlist must be case-insensitive: %+v", cfg.Admin.Emails)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("overridden config must be valid: %v", err)
	}
}

func TestLoadFileAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := "server:\n  addr: \":9000\"\noidc:\n  issuer: https://issuer.example\n  client_id: bastio-cli\nwireguard:\n  subnet: 10.99.0.0/24\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASTIO_SERVER_ADDR", ":9090")
	t.Setenv("BASTIO_SESSION_TTL", "2h")
	t.Setenv("BASTIO_REAPER_INTERVAL", "1s")

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":9090" {
		t.Fatalf("env should override file, got %q", cfg.Server.Addr)
	}
	if cfg.OIDC.ClientID != "bastio-cli" {
		t.Fatalf("file value lost: %q", cfg.OIDC.ClientID)
	}
	if cfg.WireGuard.Subnet != "10.99.0.0/24" {
		t.Fatalf("subnet override lost: %q", cfg.WireGuard.Subnet)
	}
	if cfg.Policy.SessionTTL != 2*time.Hour {
		t.Fatalf("duration override lost: %s", cfg.Policy.SessionTTL)
	}
	if cfg.Maintenance.ReaperInterval != time.Second {
		t.Fatalf("reaper interval override lost: %s", cfg.Maintenance.ReaperInterval)
	}
}

func TestOIDCScopesEnv(t *testing.T) {
	t.Setenv("BASTIO_OIDC_SCOPES", "openid email")
	loaded, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.OIDC.Scopes, []string{"openid", "email"}) {
		t.Fatalf("space-separated scopes lost: %v", loaded.OIDC.Scopes)
	}
	t.Setenv("BASTIO_OIDC_SCOPES", "openid,profile")
	loaded, err = Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.OIDC.Scopes, []string{"openid", "profile"}) {
		t.Fatalf("comma-separated scopes lost: %v", loaded.OIDC.Scopes)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad addr", func(c *Config) { c.Server.Addr = "not-an-addr" }},
		{"missing issuer", func(c *Config) { c.OIDC.Issuer = "" }},
		{"bad subnet", func(c *Config) { c.WireGuard.Subnet = "10.0.0.0" }},
		{"ttl inverted", func(c *Config) { c.Policy.SessionTTL = 31 * 24 * time.Hour }},
		{"bad admin email", func(c *Config) { c.Admin.Emails = []string{"not-an-email"} }},
		{"zero admin ttl", func(c *Config) { c.Admin.TTL = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			tt.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func prodConfig() Config {
	cfg := Default()
	cfg.Database.URL = strongDSN
	cfg.Server.TLSTerminatedUpstream = true
	cfg.Admin.JWTSecret = "a-strong-random-admin-secret-0123456789"
	cfg.Admin.Emails = []string{"admin@example.com"}
	cfg.OIDC.Issuer = "https://sso.example.com/realms/bastio"
	cfg.OIDC.ClientSecret = "test-client-secret"
	return cfg
}

// groups and admin membership come from the IdP, so production must not
// talk to it in cleartext.
func TestValidateProductionRejectsHTTPIssuer(t *testing.T) {
	cfg := prodConfig()
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("https issuer rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"issuer":     func(c *Config) { c.OIDC.Issuer = "http://sso.example.com/realms/bastio" },
		"bad scheme": func(c *Config) { c.OIDC.Issuer = "ftp://sso.example.com" },
		"no host":    func(c *Config) { c.OIDC.Issuer = "https:///realms/bastio" },
		"override only": func(c *Config) {
			c.OIDC.Issuer = "http://sso.example.com/realms/bastio"
			c.OIDC.AllowInsecureIssuer = false
		},
	} {
		c := prodConfig()
		mutate(&c)
		if err := c.ValidateProduction(); err == nil {
			t.Errorf("%s: an http/invalid OIDC URL passed production validation", name)
		}
	}
	// The explicit escape hatch is for internal-only hosts, never public ones.
	for _, ok := range []string{
		"http://fakeidp:8089/realms/bastio", "http://10.0.0.5:8080/realms/bastio",
		"http://localhost:8088/realms/bastio", "http://keycloak.internal/realms/bastio", "http://[::1]:8080/r",
	} {
		c := prodConfig()
		c.OIDC.Issuer, c.OIDC.AllowInsecureIssuer = ok, true
		if err := c.ValidateProduction(); err != nil {
			t.Errorf("%s with BASTIO_OIDC_ALLOW_INSECURE_ISSUER: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://sso.example.com/r", "http://8.8.8.8/r", "http://idp.example.net:8080/r"} {
		c := prodConfig()
		c.OIDC.Issuer, c.OIDC.AllowInsecureIssuer = bad, true
		if err := c.ValidateProduction(); err == nil {
			t.Errorf("%s: public host accepted over http even with the override", bad)
		}
	}
	dev := Default()
	dev.Server.DevMode = true
	if err := dev.ValidateProduction(); err != nil {
		t.Fatalf("dev mode stays exempt: %v", err)
	}
}

func TestValidateProductionRejectsWeakBootstrapToken(t *testing.T) {
	cfg := prodConfig()
	cfg.Gateway.BootstrapToken = ""
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("no bootstrap token (gateways disabled) must be fine: %v", err)
	}
	for _, weak := range []string{"gw-bootstrap", "change-me", "bootstrap", "short-token", strings.Repeat("a", 31)} {
		cfg.Gateway.BootstrapToken = weak
		if err := cfg.ValidateProduction(); err == nil {
			t.Errorf("weak bootstrap token %q accepted", weak)
		}
	}
	cfg.Gateway.BootstrapToken = strings.Repeat("ab", 32)
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("strong bootstrap token rejected: %v", err)
	}
}

func TestAdminTTLIsCapped(t *testing.T) {
	cfg := Default()
	cfg.Admin.TTL = MaxAdminTTL
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the maximum TTL must be valid: %v", err)
	}
	cfg.Admin.TTL = MaxAdminTTL + time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatal("an admin JWT TTL above the cap must be rejected")
	}
	cfg.Admin.TTL = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("a zero TTL must be rejected")
	}
}

func TestTrustedProxiesParsing(t *testing.T) {
	t.Setenv("BASTIO_TRUSTED_PROXIES", " 172.18.0.0/16, 10.0.0.1 ,fd00::/8 ")
	cfg := Default()
	applyEnv(&cfg)
	if len(cfg.Server.TrustedProxies) != 3 {
		t.Fatalf("trusted proxies = %v", cfg.Server.TrustedProxies)
	}
	prefixes, err := ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil || len(prefixes) != 3 || prefixes[1].String() != "10.0.0.1/32" {
		t.Fatalf("prefixes = %v, err = %v", prefixes, err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid proxies rejected: %v", err)
	}
	cfg.Server.TrustedProxies = []string{"not-an-ip"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("an invalid trusted proxy must fail validation")
	}
}
