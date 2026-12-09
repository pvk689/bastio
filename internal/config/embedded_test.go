package config

import "testing"

func TestEmbeddedDataplaneEnv(t *testing.T) {
	if !Default().Server.EmbeddedDataplane {
		t.Fatal("embedded data plane must default to on")
	}
	for v, want := range map[string]bool{"0": false, "false": false, "off": false, "1": true, "true": true} {
		t.Setenv("BASTIO_EMBEDDED_DATAPLANE", v)
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.EmbeddedDataplane != want {
			t.Fatalf("BASTIO_EMBEDDED_DATAPLANE=%q -> %v, want %v", v, cfg.Server.EmbeddedDataplane, want)
		}
	}
}

// Control-plane-only mode is not dev mode: production validation (HTTPS, TLS,
// strong admin secret) must still reject weak configs.
func TestControlPlaneOnlyStillValidatesProduction(t *testing.T) {
	cfg := Default()
	cfg.Server.EmbeddedDataplane = false
	cfg.Database.URL = strongDSN
	cfg.Server.TLSTerminatedUpstream = true
	cfg.OIDC.Issuer = "https://sso.example.com/realms/bastio"
	cfg.OIDC.ClientSecret = "test-client-secret"
	cfg.Admin.Emails = []string{"admin@example.com"}
	cfg.Admin.JWTSecret = DevAdminJWTSecret
	if cfg.ValidateProduction() == nil {
		t.Fatal("the dev admin JWT secret must be rejected without dev mode")
	}
	cfg.Admin.JWTSecret = "short"
	if cfg.ValidateProduction() == nil {
		t.Fatal("a short admin JWT secret must be rejected")
	}
	cfg.Admin.JWTSecret = "a-strong-random-admin-secret-0123456789"
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatalf("strong control-plane-only config rejected: %v", err)
	}
	cfg.Server.TLSTerminatedUpstream = false
	if cfg.ValidateProduction() == nil {
		t.Fatal("missing TLS must be rejected in control-plane-only mode")
	}
}
