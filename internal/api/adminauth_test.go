package api

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/store"
)

const testAdminJWTSecret = "unit-test-admin-jwt-secret-0123456789"

func mustAdminToken(t *testing.T, claims adminClaims) string {
	t.Helper()
	tok, err := encodeAdminJWT(testAdminJWTSecret, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func testAdminConfig() config.Config {
	cfg := config.Default()
	cfg.Admin.JWTSecret = testAdminJWTSecret
	cfg.Admin.Emails = []string{"Admin@Example.com", "u1@example.com"}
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
	futureIat, err := encodeAdminJWT(testAdminJWTSecret, adminClaims{Sub: "u1", Iat: now.Add(time.Minute).Unix(), Exp: now.Add(time.Hour).Unix(), Iss: adminJWTIssuer, Aud: adminJWTAudience})
	if err != nil {
		t.Fatal(err)
	}
	badOrder, err := encodeAdminJWT(testAdminJWTSecret, adminClaims{Sub: "u1", Iat: now.Add(time.Hour).Unix(), Exp: now.Add(time.Minute).Unix(), Iss: adminJWTIssuer, Aud: adminJWTAudience})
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
		{"future iat", testAdminJWTSecret, futureIat},
		{"iat after exp", testAdminJWTSecret, badOrder},
		{"missing iat", testAdminJWTSecret, mustAdminToken(t, adminClaims{Sub: "u1", Exp: now.Add(time.Hour).Unix(), Iss: adminJWTIssuer, Aud: adminJWTAudience})},
		{"zero iat", testAdminJWTSecret, mustAdminToken(t, adminClaims{Sub: "u1", Iat: 0, Exp: now.Add(time.Hour).Unix(), Iss: adminJWTIssuer, Aud: adminJWTAudience})},
		{"tampered signature", testAdminJWTSecret, tampered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAdminJWT(tc.secret, tc.token, now); !errors.Is(err, errInvalidAdminJWT) {
				t.Fatalf("parse error = %v, want errInvalidAdminJWT", err)
			}
		})
	}
}

func TestAdminLoginIssuesJWTForAllowlistedEmail(t *testing.T) {
	a := &fakeAuth{identity: &auth.Identity{UserID: "u1", Email: "admin@example.com"}}
	ps := newMemStore()
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/login",
		`{"login_code":"WXYZ-2345"}`, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d: %v", resp.StatusCode, out)
	}
	if out["user_id"] != "u1" || out["email"] != "admin@example.com" {
		t.Fatalf("unexpected login identity: %v", out)
	}
	if len(ps.audits) != 1 || ps.audits[0] != "auth.login" || ps.auditActors[0] != "u1" {
		t.Fatalf("admin login success audit actions=%v actors=%v", ps.audits, ps.auditActors)
	}
	meta := ps.auditMetas[0]
	if meta["context"] != "ui" || meta["outcome"] != "success" || meta["reason"] != "authenticated" || meta["via"] != nil {
		t.Fatalf("unexpected admin login audit metadata %#v", meta)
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

func TestAdminLoginRejectsNonAllowlistedEmailAndBadCode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		email   string
		err     error
		ctx     auth.LoginContext
		want    int
		wantErr string
	}{
		{"allowlisted email", `{"login_code":"ABCD-EFGH"}`, "u1@example.com", nil, auth.ContextUI, http.StatusOK, ""},
		{"case-insensitive allowlist", `{"login_code":"ABCD-EFGH"}`, "ADMIN@EXAMPLE.COM", nil, auth.ContextUI, http.StatusOK, ""},
		{"not allowlisted", `{"login_code":"ABCD-EFGH"}`, "bob@example.com", nil, auth.ContextUI, http.StatusForbidden, "admin_forbidden"},
		{"cli context code", `{"login_code":"ABCD-EFGH"}`, "admin@example.com", nil, auth.ContextCLI, http.StatusForbidden, "admin_forbidden"},
		{"unknown context", `{"login_code":"ABCD-EFGH"}`, "admin@example.com", nil, "other", http.StatusForbidden, "admin_forbidden"},
		{"disabled account", `{"login_code":"ABCD-EFGH"}`, "admin@example.com", auth.ErrUserDisabled, auth.ContextUI, http.StatusForbidden, "user_disabled"},
		{"invalid code", `{"login_code":"BAD"}`, "", auth.ErrInvalidLoginCode, auth.ContextUI, http.StatusUnauthorized, "invalid_grant"},
		{"internal error", `{"login_code":"ABCD-EFGH"}`, "admin@example.com", errors.New("secret backend detail"), auth.ContextUI, http.StatusBadGateway, "store_error"},
		{"missing code", `{}`, "admin@example.com", nil, auth.ContextUI, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{identity: &auth.Identity{UserID: "u1", Email: tc.email},
				adminErr: tc.err, adminContext: tc.ctx}
			ps := newMemStore()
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
			shouldAudit := tc.want == http.StatusOK || tc.name == "not allowlisted" || tc.name == "cli context code" || tc.name == "disabled account" || tc.name == "internal error" || tc.name == "invalid code" || tc.name == "unknown context"
			if len(ps.audits) != map[bool]int{true: 1, false: 0}[shouldAudit] {
				t.Fatalf("unexpected audit presence: actions=%v", ps.audits)
			}
			if shouldAudit && ps.auditMetas[0]["outcome"] != map[bool]string{true: "success", false: "failure"}[tc.want == http.StatusOK] {
				t.Fatalf("login outcome not audited: actions=%v metadata=%v", ps.audits, ps.auditMetas)
			}
			if tc.name == "not allowlisted" && ps.auditActors[0] != "u1" {
				t.Fatalf("verified rejected actor missing from audit: %v", ps.auditActors)
			}
			if tc.name == "disabled account" && ps.auditActors[0] != "u1" {
				t.Fatalf("verified disabled actor missing from audit: %v", ps.auditActors)
			}
			if shouldAudit {
				wantContext, wantReason := "unknown", ""
				switch tc.name {
				case "allowlisted email", "case-insensitive allowlist":
					wantContext, wantReason = "ui", "authenticated"
				case "not allowlisted":
					wantContext, wantReason = "ui", "not_admin"
				case "cli context code":
					wantContext, wantReason = "cli", "wrong_context"
				case "unknown context":
					wantReason = "wrong_context"
				case "disabled account":
					wantContext, wantReason = "ui", "user_disabled"
				case "invalid code":
					wantReason = "invalid_code"
				case "internal error":
					wantReason = "internal_error"
				}
				if ps.auditMetas[0]["context"] != wantContext || ps.auditMetas[0]["reason"] != wantReason || ps.auditMetas[0]["outcome"] != map[bool]string{true: "success", false: "failure"}[tc.want == http.StatusOK] {
					t.Errorf("audit metadata = %#v, want context=%s reason=%s", ps.auditMetas[0], wantContext, wantReason)
				}
				if (tc.name == "invalid code" || tc.name == "internal error") && ps.auditActors[0] != "" {
					t.Errorf("unverified failure actor = %q", ps.auditActors[0])
				}
				if tc.name == "disabled account" && ps.auditMetas[0]["context"] != "ui" {
					t.Errorf("disabled audit lost verified bound context: %#v", ps.auditMetas[0])
				}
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

	headers := testAdminHeaders(t)
	headers["User-Agent"] = "bastio-admin-test/1.0"
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"audit","effect":"allow","subjects":{"users":["*"]}}`, "", headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d: %v", resp.StatusCode, out)
	}
	if len(ps.auditActors) != 1 || ps.auditActors[0] != "admin-user" {
		t.Fatalf("audit actor = %v, want [admin-user]", ps.auditActors)
	}
	if ps.auditMetas[0]["via"] != "admin_jwt" {
		t.Fatalf("audit metadata = %v, want via=admin_jwt", ps.auditMetas[0])
	}
	if ps.auditMetas[0]["source_ip"] != "127.0.0.1" {
		t.Fatalf("audit metadata source_ip = %v, want 127.0.0.1", ps.auditMetas[0]["source_ip"])
	}
	if ps.auditMetas[0]["user_agent"] != "bastio-admin-test/1.0" {
		t.Fatalf("audit metadata user_agent = %v", ps.auditMetas[0]["user_agent"])
	}
}

func TestInternalStoreErrorIsNotReturnedToClient(t *testing.T) {
	ps := newMemStore()
	ps.rulesErr = errors.New("pgx: password=secret internal-host")
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	var logs bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(oldWriter) })
	resp, body := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/rules", "", "", testAdminHeaders(t))
	description, _ := body["error_description"].(string)
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(description, "secret") || strings.Contains(description, "pgx") || description != "could not load rules" {
		t.Fatalf("backend detail leaked: status=%d response=%v", resp.StatusCode, body)
	}
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "internal-host") {
		t.Fatalf("backend secret leaked in log: %s", logs.String())
	}
}

func TestAdminMutationWarnsIfAuditFails(t *testing.T) {
	ps := newMemStore()
	ps.auditErr = errors.New("audit backend unavailable")
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules", `{"name":"warn","effect":"allow","subjects":{"users":["*"]}}`, "", testAdminHeaders(t))
	warnings, _ := out["warnings"].([]any)
	if resp.StatusCode != http.StatusCreated || len(warnings) == 0 {
		t.Fatalf("mutation response = %d %v", resp.StatusCode, out)
	}
}

func TestAdminJWTAllowsIssuedAtWithinClockSkew(t *testing.T) {
	now := time.Now()
	tok, err := encodeAdminJWT(testAdminJWTSecret, adminClaims{Sub: "u1", Iat: now.Add(-time.Minute).Unix(), Exp: now.Add(time.Hour).Unix(), Iss: adminJWTIssuer, Aud: adminJWTAudience})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAdminJWT(testAdminJWTSecret, tok, now); err != nil {
		t.Fatalf("valid recent iat rejected: %v", err)
	}
}

func TestDisableUserWarnsOnCleanupFailure(t *testing.T) {
	ps := newMemStore()
	ps.cleanupErr = errors.New("backend unavailable")
	ps.sessionsUser["u1"] = []store.SessionRow{{ID: "s1"}}
	ps.sessionPeers["s1"] = []store.SessionPeer{{PublicKey: "peer", IP: "10.42.0.2"}}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/users/u1", `{"status":"disabled"}`, "", testAdminHeaders(t))
	warnings, _ := out["warnings"].([]any)
	if resp.StatusCode != http.StatusOK || ps.userStatus["u1"] != "disabled" || len(warnings) == 0 {
		t.Fatalf("disable response=%d body=%v status=%q", resp.StatusCode, out, ps.userStatus["u1"])
	}
}

func TestDisableTransactionFailureIsNotNotFound(t *testing.T) {
	ps := newMemStore()
	ps.disableErr = errors.New("db secret=never-log")
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/users/u1", `{"status":"disabled"}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusBadGateway || out["error"] != "store_error" || ps.userStatus["u1"] != "" {
		t.Fatalf("disable transaction failure handling incorrect: %d %v status=%q", resp.StatusCode, out, ps.userStatus["u1"])
	}
}

func TestGroupMemberErrorsDistinguishNotFoundFromStore(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		code   string
		status int
	}{{"missing user", store.ErrUserNotFound, "not_found", http.StatusNotFound}, {"store failure", errors.New("db secret=never-log"), "store_error", http.StatusBadGateway}} {
		t.Run(tc.name, func(t *testing.T) {
			ps := newMemStore()
			ps.membershipErr = tc.err
			ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
			defer ts.Close()
			resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/group-1/members", `{"user_ids":["u1"]}`, "", testAdminHeaders(t))
			if resp.StatusCode != tc.status || out["error"] != tc.code {
				t.Fatalf("got %d %v", resp.StatusCode, out)
			}
		})
	}
}
