package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pvk689/bastio/internal/auth"
)

type fakeAuth struct {
	device    *auth.DeviceCode
	deviceErr error
	poll      *auth.Tokens
	pollErr   error
	identity  *auth.Identity
	token     string
	revokeErr error
	revoked   string
}

func (f *fakeAuth) StartDevice(context.Context) (*auth.DeviceCode, error) {
	return f.device, f.deviceErr
}
func (f *fakeAuth) PollDevice(context.Context, string) (*auth.Tokens, error) {
	return f.poll, f.pollErr
}
func (f *fakeAuth) Refresh(context.Context, string) (*auth.Tokens, error) { return f.poll, f.pollErr }
func (f *fakeAuth) Validate(_ context.Context, tok string) (*auth.Identity, error) {
	if tok != f.token || f.identity == nil {
		return nil, auth.ErrInvalidToken
	}
	return f.identity, nil
}
func (f *fakeAuth) Revoke(_ context.Context, tok string) error {
	f.revoked = tok
	return f.revokeErr
}

func newTestServer(t *testing.T, a *fakeAuth) *httptest.Server {
	t.Helper()
	s := New(testAdminConfig(), a, nil, nil, nil, nil, "serverpub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func postJSON(t *testing.T, url, body string) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestDeviceCodeEndpoint(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{device: &auth.DeviceCode{
		DeviceCode: "dc", UserCode: "ABCD-1234", VerificationURI: "http://idp/device",
		VerificationURIComplete: "http://idp/device?user_code=ABCD-1234", ExpiresIn: 600,
	}})
	resp, out := postJSON(t, ts.URL+"/device/code", `{}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %v", resp.StatusCode, out)
	}
	if out["user_code"] != "ABCD-1234" {
		t.Fatalf("unexpected response %v", out)
	}
	// Additive field: the browser target with the code already filled in.
	if out["verification_uri_complete"] != "http://idp/device?user_code=ABCD-1234" {
		t.Fatalf("verification_uri_complete not passed through: %v", out)
	}
}

func TestTokenEndpointPendingAndSuccess(t *testing.T) {
	a := &fakeAuth{pollErr: auth.ErrPending}
	ts := newTestServer(t, a)
	resp, out := postJSON(t, ts.URL+"/token", `{"grant_type":"device_code","device_code":"dc"}`)
	if resp.StatusCode != http.StatusConflict || out["error"] != "authorization_pending" {
		t.Fatalf("pending: status %d body %v", resp.StatusCode, out)
	}

	a.pollErr = nil
	a.poll = &auth.Tokens{AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 28800,
		User: &auth.Identity{UserID: "u1", Email: "u@example.com"}}
	resp, out = postJSON(t, ts.URL+"/token", `{"grant_type":"device_code","device_code":"dc"}`)
	if resp.StatusCode != http.StatusOK || out["access_token"] != "access" {
		t.Fatalf("success: status %d body %v", resp.StatusCode, out)
	}
}

func TestTokenEndpointRefreshReuse(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{pollErr: auth.ErrReuseDetected})
	resp, out := postJSON(t, ts.URL+"/token", `{"grant_type":"refresh_token","refresh_token":"r"}`)
	if resp.StatusCode != http.StatusUnauthorized || out["error"] != "reuse_detected" {
		t.Fatalf("status %d body %v", resp.StatusCode, out)
	}
}

func TestSessionRequiresBearer(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{})
	resp, err := http.Get(ts.URL + "/sessions/current")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}

func TestLogoutRevokesBearerToken(t *testing.T) {
	a := &fakeAuth{}
	ts := newTestServer(t, a)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer access-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if a.revoked != "access-token" {
		t.Fatalf("revoke called with %q", a.revoked)
	}

	unauth, err := http.Post(ts.URL+"/logout", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("logout without bearer: got %d", unauth.StatusCode)
	}
}

func TestAdminJWTRequired(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{})
	resp, err := http.Get(ts.URL + "/admin/users")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}

func TestAuthErrorMappingAllCodes(t *testing.T) {
	cases := []struct {
		err    error
		status int
	}{
		{auth.ErrPending, http.StatusConflict},
		{auth.ErrExpired, http.StatusGone},
		{auth.ErrDenied, http.StatusForbidden},
		{auth.ErrReuseDetected, http.StatusUnauthorized},
		{errors.New("boom"), http.StatusBadGateway},
	}
	for _, tc := range cases {
		ts := newTestServer(t, &fakeAuth{pollErr: tc.err})
		resp, _ := postJSON(t, ts.URL+"/token", `{"device_code":"dc"}`)
		if resp.StatusCode != tc.status {
			t.Errorf("err %v: got %d want %d", tc.err, resp.StatusCode, tc.status)
		}
	}
}
