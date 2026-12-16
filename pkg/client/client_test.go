package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEffectiveProfilesSynthesizesLegacySession(t *testing.T) {
	sc := SessionConfig{
		Interface: "wg0", ServerPubKey: "pub0", Endpoint: "gw.example:51820",
		AssignedIP: "10.43.0.4/32", AssignedIPv6: "fd00:7670:6e00::4/128",
		AllowedIPs: []string{"10.10.0.0/16"}, DNS: "10.43.0.1", MTU: 1420,
		ExpiresIn: 3600, PolicyVersion: 7,
	}
	profiles := sc.EffectiveProfiles()
	if len(profiles) != 1 {
		t.Fatalf("EffectiveProfiles returned %d profiles, want 1", len(profiles))
	}
	p := profiles[0]
	if p.Index != 0 || p.GatewayID != "" || p.GatewayName != "embedded" ||
		p.Interface != "wg0" || p.ServerPubKey != "pub0" || p.Endpoint != "gw.example:51820" ||
		p.AssignedIP != "10.43.0.4/32" || p.AssignedIPv6 != "fd00:7670:6e00::4/128" ||
		p.DNS != "10.43.0.1" || p.MTU != 1420 || len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != "10.10.0.0/16" {
		t.Fatalf("synthesised profile does not match flat fields: %+v", p)
	}
	// The returned slice must not alias the response.
	p.AllowedIPs[0] = "changed"
	if sc.AllowedIPs[0] != "10.10.0.0/16" {
		t.Fatal("EffectiveProfiles aliased AllowedIPs from the flat fields")
	}
}

func TestGatewayTelemetryReportBoundedAndSeparateEndpoint(t *testing.T) {
	var path, auth string
	var body map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	c := New(ts.URL)
	report := GatewayTelemetry{ProtocolVersion: 1, Peers: []GatewayPeerTelemetry{{PeerID: "peer-row", ReceiveBytes: 4, TransmitBytes: 9}}}
	if err := c.GatewayReportTelemetry(context.Background(), "token", report); err != nil {
		t.Fatal(err)
	}
	if path != "/gateway/telemetry" || auth != "Bearer token" || body["v"] != float64(1) {
		t.Fatalf("request path=%q auth=%q body=%v", path, auth, body)
	}
	tooMany := report
	tooMany.Peers = make([]GatewayPeerTelemetry, MaxGatewayTelemetryPeers+1)
	if err := c.GatewayReportTelemetry(context.Background(), "token", tooMany); err == nil {
		t.Fatal("oversized telemetry batch was accepted")
	}
}

func TestSessionConfigMultiProfileJSON(t *testing.T) {
	raw := `{
		"interface":"wg0","server_public_key":"pub0","endpoint":"127.0.0.1:51820",
		"assigned_ip":"10.43.0.4/32","assigned_ipv6":"fd00:7670:6e00::4/128",
		"allowed_ips":["10.10.0.0/16"],"dns":"10.43.0.1","mtu":1420,
		"expires_in":3600,"policy_version":3,
		"profiles":[
			{"index":0,"gateway_id":"","gateway_name":"embedded","interface":"wg0",
			 "server_public_key":"pub0","endpoint":"127.0.0.1:51820","assigned_ip":"10.43.0.4/32",
			 "assigned_ipv6":"fd00:7670:6e00::4/128","allowed_ips":["10.10.0.0/16"],"dns":"10.43.0.1","mtu":1420},
			{"index":1,"gateway_id":"gw-2","gateway_name":"eu-west","interface":"wg1",
			 "server_public_key":"pub1","endpoint":"198.51.100.2:51820","assigned_ip":"10.43.1.5/32",
			 "assigned_ipv6":"fd00:7670:6e00::105/128","allowed_ips":["10.20.0.0/16"],"dns":"10.43.1.1","mtu":1380}
		]}`
	var sc SessionConfig
	if err := json.Unmarshal([]byte(raw), &sc); err != nil {
		t.Fatal(err)
	}
	profiles := sc.EffectiveProfiles()
	if len(profiles) != 2 {
		t.Fatalf("got %d profiles, want 2", len(profiles))
	}
	if profiles[0].GatewayName != "embedded" || profiles[0].Interface != "wg0" {
		t.Errorf("profile 0 = %+v", profiles[0])
	}
	if profiles[1].Index != 1 || profiles[1].GatewayID != "gw-2" || profiles[1].GatewayName != "eu-west" ||
		profiles[1].Interface != "wg1" || profiles[1].ServerPubKey != "pub1" ||
		profiles[1].Endpoint != "198.51.100.2:51820" || profiles[1].AssignedIP != "10.43.1.5/32" ||
		profiles[1].AssignedIPv6 != "fd00:7670:6e00::105/128" ||
		len(profiles[1].AllowedIPs) != 1 || profiles[1].AllowedIPs[0] != "10.20.0.0/16" ||
		profiles[1].DNS != "10.43.1.1" || profiles[1].MTU != 1380 {
		t.Errorf("profile 1 = %+v", profiles[1])
	}
	// Flat fields still describe profile 0.
	if sc.Interface != "wg0" || sc.PolicyVersion != 3 || sc.ExpiresIn != 3600 {
		t.Errorf("flat fields were lost: %+v", sc)
	}
}

func TestLoginAndErrorMapping(t *testing.T) {
	var got map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/login" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		got = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["code"] == "BAD" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"expired"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"a","refresh_token":"r","expires_in":28800,` +
			`"user":{"user_id":"u1","email":"alice@example.com","groups":[]}}`))
	}))
	defer ts.Close()

	c := New(ts.URL)
	tokens, err := c.Login(context.Background(), "ABCD-EFGH")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken != "a" || tokens.User == nil || tokens.User.Email != "alice@example.com" {
		t.Fatalf("unexpected tokens %+v", tokens)
	}
	if got["code"] != "ABCD-EFGH" {
		t.Fatalf("login body = %v", got)
	}
	if u := c.LoginURL("cli"); u != ts.URL+"/auth/google/start?context=cli" {
		t.Fatalf("LoginURL = %q", u)
	}
	_, err = c.Login(context.Background(), "BAD")
	if !isAPIError(err, "invalid_grant", http.StatusUnauthorized) {
		t.Fatalf("expected mapped API error, got %v", err)
	}
}

func isAPIError(err error, code string, status int) bool {
	e, ok := err.(*Error)
	return ok && e.Code == code && e.Status == status
}

// TestNoSelfAssertedDeviceHeaders checks that the client sends no device
// posture claims: posture was removed with the Google migration and the server
// never trusted client assertions.
func TestNoSelfAssertedDeviceHeaders(t *testing.T) {
	var seen http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	c := New(ts.URL)
	if err := c.Logout(context.Background(), "token"); err != nil {
		t.Fatal(err)
	}
	for name := range seen {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-bastio-device-") ||
			lower == "x-bastio-client-version" || lower == "x-bastio-managed" ||
			strings.Contains(lower, "posture") {
			t.Errorf("unexpected self-asserted device header %q", name)
		}
	}
}

func TestRequireSecureRejectsRemoteHTTP(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://bastio.example.com", true},
		{"http://127.0.0.1:8080", true},
		{"http://localhost:8080", true},
		{"http://[::1]:8080", true},
		{"http://bastio.example.com", false},
		{"http://10.0.0.5:8080", false},
	} {
		c := New(tc.url)
		c.RequireSecure = true
		err := c.checkSecure()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.url, err, tc.ok)
		}
	}
	c := New("http://bastio.example.com")
	if err := c.checkSecure(); err != nil {
		t.Errorf("RequireSecure=false must not restrict (bastiogw): %v", err)
	}
}

// a redirect must not be followed (the bearer token would be replayed
// to the redirect target).
func TestClientDoesNotFollowRedirects(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer src.Close()
	_, err := New(src.URL).Current(context.Background(), "secret-token")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "redirect" {
		t.Errorf("err = %v, want redirect error", err)
	}
	if hit {
		t.Error("redirect target was contacted with the bearer token")
	}
}

// The agent reports how many times it tried; an agent with nothing to report
// sends no field at all (older control planes ignore unknown fields anyway).
func TestGatewayNackSendsAttemptsOnlyWhenKnown(t *testing.T) {
	var got map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()
	c := New(ts.URL)
	if err := c.GatewayNack(context.Background(), "tok", []int64{1, 2}, "why", 5); err != nil {
		t.Fatal(err)
	}
	if got["attempts"] != float64(5) || got["reason"] != "why" {
		t.Fatalf("nack body = %v, want attempts=5", got)
	}
	if err := c.GatewayNack(context.Background(), "tok", []int64{1}, "why", 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["attempts"]; ok {
		t.Fatalf("attempts must be omitted when unknown: %v", got)
	}
}
