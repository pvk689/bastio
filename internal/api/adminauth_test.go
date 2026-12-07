package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/config"
)

const testAdminJWTSecret = "unit-test-admin-jwt-secret-0123456789"

func testAdminConfig() config.Config {
	cfg := config.Default()
	cfg.Admin.JWTSecret = testAdminJWTSecret
	cfg.Admin.Group = "bastio-admins"
	cfg.Admin.TTL = time.Hour
	return cfg
}

func testAdminJWT(t *testing.T, subject string) string {
	t.Helper()
	tok, _, err := mintAdminJWT(testAdminJWTSecret, time.Hour, subject, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func testAdminHeaders(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "admin-user")}
}

func TestAdminJWTRoundTrip(t *testing.T) {
	now := time.Now()
	tok, expiresIn, err := mintAdminJWT(testAdminJWTSecret, 90*time.Minute, "u1", now)
	if err != nil {
		t.Fatal(err)
	}
	if expiresIn != 5400 {
		t.Fatalf("expires_in = %d, want 5400", expiresIn)
	}
	claims, err := parseAdminJWT(testAdminJWTSecret, tok, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != "u1" || claims.Iss != adminJWTIssuer || claims.Aud != adminJWTAudience {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.Exp <= claims.Iat || claims.Exp > now.Add(90*time.Minute).Unix()+1 {
		t.Fatalf("unexpected times: iat=%d exp=%d", claims.Iat, claims.Exp)
	}
	if strings.Contains(tok, "u1") {
		t.Fatal("JWT payload must be encoded, not embedded verbatim")
	}
}

func TestAdminJWTRejectsForgedExpiredAndWrongAudience(t *testing.T) {
	now := time.Now()
	expired, _, err := mintAdminJWT(testAdminJWTSecret, time.Hour, "u1", now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	otherSecret, _, err := mintAdminJWT("a-completely-different-secret-123", time.Hour, "u1", now)
	if err != nil {
		t.Fatal(err)
	}
	wrongAud, err := encodeAdminJWT(testAdminJWTSecret, adminClaims{
		Sub: "u1", Iat: now.Unix(), Exp: now.Add(time.Hour).Unix(),
		Iss: adminJWTIssuer, Aud: "some-other-api",
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongIss, err := encodeAdminJWT(testAdminJWTSecret, adminClaims{
		Sub: "u1", Iat: now.Unix(), Exp: now.Add(time.Hour).Unix(),
		Iss: "evil", Aud: adminJWTAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	tampered := testAdminJWT(t, "u1")
	tampered = tampered[:len(tampered)-3] + "AAA"

	for _, tc := range []struct {
		name   string
		secret string
		token  string
	}{
		{"garbage", testAdminJWTSecret, "not-a-jwt"},
		{"empty secret", "", testAdminJWT(t, "u1")},
		{"wrong secret", testAdminJWTSecret, otherSecret},
		{"expired", testAdminJWTSecret, expired},
		{"wrong audience", testAdminJWTSecret, wrongAud},
		{"wrong issuer", testAdminJWTSecret, wrongIss},
		{"tampered signature", testAdminJWTSecret, tampered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAdminJWT(tc.secret, tc.token, now); !errors.Is(err, errInvalidAdminJWT) {
				t.Fatalf("parse error = %v, want errInvalidAdminJWT", err)
			}
		})
	}
}

func TestAdminLoginIssuesJWTForIdPGroup(t *testing.T) {
	a := &fakeAuth{token: "opaque-bastio-token", identity: &auth.Identity{
		UserID: "u1", Email: "admin@example.com", Groups: []string{"bastio-admins"},
	}}
	ps := newMemStore()
	ps.idpGroups["u1"] = []string{"bastio-admins"}
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/login",
		`{"token":"opaque-bastio-token"}`, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d: %v", resp.StatusCode, out)
	}
	if out["user_id"] != "u1" || out["email"] != "admin@example.com" {
		t.Fatalf("unexpected login identity: %v", out)
	}
	if out["expires_in"] != float64(3600) {
		t.Fatalf("expires_in = %v, want 3600", out["expires_in"])
	}
	tok, ok := out["access_token"].(string)
	if !ok || tok == "" {
		t.Fatalf("missing access_token: %v", out)
	}
	if len(out) != 4 {
		t.Fatalf("unexpected response fields: %v", out)
	}
	for key, value := range out {
		if sv, ok := value.(string); ok && strings.Contains(sv, "opaque-bastio-token") {
			t.Fatalf("%s leaked the opaque IdP/Bastio token", key)
		}
	}
	claims, err := parseAdminJWT(testAdminJWTSecret, tok, time.Now())
	if err != nil || claims.Sub != "u1" {
		t.Fatalf("issued token does not verify: %+v, %v", claims, err)
	}

	// The returned token is accepted by the protected admin API.
	resp, _ = doWithHeaders(t, http.MethodGet, ts.URL+"/admin/users", "", tok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin users with issued token = %d", resp.StatusCode)
	}
}

func TestAdminLoginRejectsLocalOnlyGroupAndBadToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		idp     []string
		want    int
		wantErr string
	}{
		{"idp group member", `{"token":"opaque"}`, []string{"bastio-admins"}, http.StatusOK, ""},
		{"local group only", `{"token":"opaque"}`, []string{"engineering"}, http.StatusForbidden, "admin_forbidden"},
		{"no group", `{"token":"opaque"}`, nil, http.StatusForbidden, "admin_forbidden"},
		{"invalid access token", `{"token":"wrong"}`, []string{"bastio-admins"}, http.StatusUnauthorized, "unauthorized"},
		{"missing token", `{}`, []string{"bastio-admins"}, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{token: "opaque", identity: &auth.Identity{UserID: "u1", Email: "u@example.com"}}
			ps := newMemStore()
			ps.idpGroups["u1"] = tc.idp
			ts := newHardenedServer(a, ps, &recordingIPAM{})
			t.Cleanup(ts.Close)
			resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/login", tc.body, "", nil)
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d: %v", resp.StatusCode, tc.want, out)
			}
			if tc.wantErr != "" && out["error"] != tc.wantErr {
				t.Fatalf("error = %v, want %q", out["error"], tc.wantErr)
			}
			if tc.want != http.StatusOK && out["access_token"] != nil {
				t.Fatalf("rejected login issued a token: %v", out)
			}
		})
	}
}

func TestAdminEndpointsRejectForgedAndExpiredJWT(t *testing.T) {
	now := time.Now()
	expired, _, _ := mintAdminJWT(testAdminJWTSecret, time.Hour, "admin-user", now.Add(-2*time.Hour))
	wrongSecret, _, _ := mintAdminJWT("a-completely-different-secret-123", time.Hour, "admin-user", now)
	wrongAud, _ := encodeAdminJWT(testAdminJWTSecret, adminClaims{
		Sub: "admin-user", Iat: now.Unix(), Exp: now.Add(time.Hour).Unix(),
		Iss: adminJWTIssuer, Aud: "not-bastio-admin-api",
	})
	ts := newHardenedServer(&fakeAuth{}, newMemStore(), &recordingIPAM{})
	t.Cleanup(ts.Close)

	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"no credentials", nil},
		{"garbage bearer", map[string]string{"Authorization": "Bearer not-a-jwt"}},
		{"wrong secret", map[string]string{"Authorization": "Bearer " + wrongSecret}},
		{"expired", map[string]string{"Authorization": "Bearer " + expired}},
		{"wrong audience", map[string]string{"Authorization": "Bearer " + wrongAud}},
		{"old shared token header", map[string]string{"X-Admin-Token": "test-admin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, out := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/users", "", "", tc.headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %v", resp.StatusCode, out)
			}
		})
	}
}

func TestAdminAuditRecordsJWTActor(t *testing.T) {
	ps := newMemStore()
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"audit","effect":"allow","subjects":{"users":["*"]}}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d: %v", resp.StatusCode, out)
	}
	if len(ps.auditActors) != 1 || ps.auditActors[0] != "admin-user" {
		t.Fatalf("audit actor = %v, want [admin-user]", ps.auditActors)
	}
	if ps.auditMetas[0]["via"] != "admin_jwt" {
		t.Fatalf("audit metadata = %v, want via=admin_jwt", ps.auditMetas[0])
	}
}
