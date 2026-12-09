package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeviceVerificationURIUsesPublicURL(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "http://203.0.113.5:8089/")
	rr := httptest.NewRecorder()
	device(rr, httptest.NewRequest(http.MethodPost, "/realms/bastio/protocol/openid-connect/auth/device", nil))
	var body struct {
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		DeviceCode              string `json:"device_code"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode device response: %v", err)
	}
	if body.DeviceCode == "" {
		t.Fatal("empty device_code")
	}
	want := "http://203.0.113.5:8089/approve?code=" + body.DeviceCode
	if body.VerificationURI != want {
		t.Fatalf("verification_uri = %q, want %q", body.VerificationURI, want)
	}
	if body.VerificationURIComplete != want {
		t.Fatalf("verification_uri_complete = %q, want %q", body.VerificationURIComplete, want)
	}
}

func TestDeviceVerificationURIDefault(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	if got := verificationBaseURL(); got != "http://localhost:8089" {
		t.Fatalf("default base = %q", got)
	}
}

func issueCode(t *testing.T) string {
	t.Helper()
	rr := httptest.NewRecorder()
	device(rr, httptest.NewRequest(http.MethodPost, "/device", nil))
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.DeviceCode == "" {
		t.Fatalf("device code: %v %s", err, rr.Body.String())
	}
	return body.DeviceCode
}

func approveReq(code, extra string, mod func(*http.Request)) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/approve?code="+code+extra, nil)
	if mod != nil {
		mod(req)
	}
	approve(rr, req)
	return rr
}

func pollToken(t *testing.T, code string) (int, map[string]any) {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(
		"grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code="+code))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func TestApprovePageStillWorksWithPublicURL(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "http://203.0.113.5:8089")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "s3cret-value")
	code := issueCode(t)
	rr := approveReq(code, "", func(r *http.Request) { r.SetBasicAuth("x", "s3cret-value") })
	if !strings.Contains(rr.Body.String(), "Approved "+code) {
		t.Fatalf("unexpected approve body: %s", rr.Body.String())
	}
}

func TestApproveRequiresSecretWhenPublic(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "s3cret-value")
	code := issueCode(t)
	if rr := approveReq(code, "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("no secret: %d, want 401", rr.Code)
	}
	if rr := approveReq(code, "", func(r *http.Request) { r.SetBasicAuth("x", "wrong") }); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d, want 401", rr.Code)
	}
	if st, _ := pollToken(t, code); st == http.StatusOK {
		t.Fatal("token issued for an unapproved code")
	}
	if rr := approveReq(code, "", func(r *http.Request) { r.Header.Set("X-Approve-Secret", "s3cret-value") }); rr.Code != http.StatusOK {
		t.Fatalf("header secret: %d, want 200", rr.Code)
	}
}

func TestPublicDefaultUserIsNotAdmin(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "s3cret-value")
	t.Setenv("BASTIO_FAKEIDP_DEFAULT_USER", "")
	code := issueCode(t)
	approveReq(code, "", func(r *http.Request) { r.SetBasicAuth("x", "s3cret-value") })
	_, out := pollToken(t, code)
	if out["access_token"] != bobToken {
		t.Fatalf("public default approved %v, want the non-admin token", out["access_token"])
	}
	// local default stays alice so E2E keeps working
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
	code = issueCode(t)
	approveReq(code, "", nil)
	if _, out = pollToken(t, code); out["access_token"] != aliceToken {
		t.Fatalf("local default token = %v", out["access_token"])
	}
}

func TestStartupRefusesPublicWithoutSecret(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
	if startupError() == nil {
		t.Fatal("public fakeidp without secret must refuse to start")
	}
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "x")
	if err := startupError(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"", "http://localhost:8089", "http://127.0.0.1:8089", "http://[::1]:8089"} {
		t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", u)
		t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
		if err := startupError(); err != nil {
			t.Fatalf("%q should be allowed without secret: %v", u, err)
		}
	}
}

func TestDeviceCodesAreRandom(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		c := issueCode(t)
		if seen[c] || strings.HasPrefix(c, "dev-device-") || len(c) < 32 {
			t.Fatalf("weak or repeated device code %q", c)
		}
		seen[c] = true
	}
	if rr := approveReq("dev-device-1", "", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("guessed code approve = %d, want 404", rr.Code)
	}
}

func TestTokenRejectsUnknownGrant(t *testing.T) {
	for _, form := range []string{"grant_type=password&username=a&password=b", "grant_type=refresh_token&refresh_token=kc-refresh", ""} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		token(rr, req)
		if rr.Code != http.StatusBadRequest || strings.Contains(rr.Body.String(), "access_token") {
			t.Fatalf("grant %q: %d %s", form, rr.Code, rr.Body.String())
		}
	}
	if st, out := pollToken(t, "never-issued"); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("unissued code: %d %v", st, out)
	}
}
