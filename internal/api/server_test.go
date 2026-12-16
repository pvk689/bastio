package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pvk689/bastio/internal/auth"
)

type fakeAuth struct {
	loginURL     string
	startErr     error
	lastContext  auth.LoginContext
	finish       *auth.LoginResult
	finishErr    error
	tokens       *auth.Tokens
	loginErr     error
	identity     *auth.Identity
	token        string
	revokeErr    error
	revoked      string
	adminErr     error
	adminContext auth.LoginContext
}

func (f *fakeAuth) StartLogin(_ context.Context, loginContext auth.LoginContext) (string, error) {
	f.lastContext = loginContext
	return f.loginURL, f.startErr
}
func (f *fakeAuth) FinishLogin(context.Context, string, string) (*auth.LoginResult, error) {
	return f.finish, f.finishErr
}
func (f *fakeAuth) Login(context.Context, string) (*auth.Tokens, error) {
	return f.tokens, f.loginErr
}
func (f *fakeAuth) ConsumeLoginCode(context.Context, string) (*auth.Identity, auth.LoginContext, error) {
	if f.adminErr != nil {
		if errors.Is(f.adminErr, auth.ErrUserDisabled) && f.identity != nil {
			ctx := f.adminContext
			if ctx == "" {
				ctx = auth.ContextUI
			}
			return f.identity, ctx, f.adminErr
		}
		return nil, "", f.adminErr
	}
	if f.identity == nil {
		return nil, auth.ContextUI, auth.ErrInvalidLoginCode
	}
	ctx := f.adminContext
	if ctx == "" {
		ctx = auth.ContextUI
	}
	return f.identity, ctx, nil
}
func (f *fakeAuth) Refresh(context.Context, string) (*auth.Tokens, error) {
	return f.tokens, f.loginErr
}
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

func getNoRedirect(t *testing.T, url string) *http.Response {
	t.Helper()
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAuthGoogleStartRedirectsToIssuer(t *testing.T) {
	a := &fakeAuth{loginURL: "https://accounts.google.com/o/oauth2/v2/auth?client_id=x"}
	ts := newTestServer(t, a)
	resp := getNoRedirect(t, ts.URL+"/auth/google/start?context=cli")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != a.loginURL {
		t.Fatalf("Location = %q, want %q", loc, a.loginURL)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the login redirect must not be cached")
	}
	if a.lastContext != auth.ContextCLI {
		t.Fatalf("context = %q", a.lastContext)
	}

	getNoRedirect(t, ts.URL+"/auth/google/start?context=ui").Body.Close()
	if a.lastContext != auth.ContextUI {
		t.Fatalf("UI context not forwarded: %q", a.lastContext)
	}
}

func TestAuthGoogleCallbackRendersCLICode(t *testing.T) {
	a := &fakeAuth{finish: &auth.LoginResult{
		User:    &auth.Identity{UserID: "verified-user", Email: "alice@example.com"},
		Context: auth.ContextCLI, Code: "ABCD-EFGH",
	}}
	ts := newTestServer(t, a)
	resp, err := http.Get(ts.URL + "/auth/google/callback?state=s&code=c")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if !strings.Contains(sb.String(), "ABCD-EFGH") || !strings.Contains(sb.String(), "Paste this code") {
		t.Fatalf("callback page does not show the code: %s", sb.String())
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the code page must not be cached")
	}
	// Use a store-backed server below for audit assertions; this test focuses on the handoff.
}

func TestAuthGoogleCallbackUIRedirects(t *testing.T) {
	cfg := testAdminConfig()
	a := &fakeAuth{finish: &auth.LoginResult{
		User: &auth.Identity{Email: "alice@example.com"}, Context: auth.ContextUI, Code: "WXYZ-2345",
	}}
	s := New(cfg, a, nil, nil, nil, nil, "serverpub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp := getNoRedirect(t, ts.URL+"/auth/google/callback?state=s&code=c")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(loc.Path, "/ui/") || loc.Query().Get("login_code") != "WXYZ-2345" {
		t.Fatalf("redirect = %q", resp.Header.Get("Location"))
	}
}

func TestAuthGoogleCallbackStateRejected(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{finishErr: auth.ErrInvalidLoginState})
	resp, err := http.Get(ts.URL + "/auth/google/callback?state=old&code=c")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed/expired state: status %d, want 400", resp.StatusCode)
	}
}

func TestLoginEndpoint(t *testing.T) {
	a := &fakeAuth{tokens: &auth.Tokens{AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 28800,
		User: &auth.Identity{UserID: "u1", Email: "u@example.com"}}}
	ts := newTestServer(t, a)
	resp, out := postJSON(t, ts.URL+"/auth/login", `{"code":"ABCD-EFGH"}`)
	if resp.StatusCode != http.StatusOK || out["access_token"] != "access" {
		t.Fatalf("status %d body %v", resp.StatusCode, out)
	}

	a.loginErr = auth.ErrInvalidLoginCode
	resp, out = postJSON(t, ts.URL+"/auth/login", `{"code":"nope"}`)
	if resp.StatusCode != http.StatusUnauthorized || out["error"] != "invalid_grant" {
		t.Fatalf("invalid code: status %d body %v", resp.StatusCode, out)
	}

	a.loginErr = auth.ErrUserDisabled
	resp, out = postJSON(t, ts.URL+"/auth/login", `{"code":"ABCD-EFGH"}`)
	if resp.StatusCode != http.StatusForbidden || out["error"] != "user_disabled" {
		t.Fatalf("disabled: status %d body %v", resp.StatusCode, out)
	}

	resp, _ = postJSON(t, ts.URL+"/auth/login", `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing code: status %d, want 400", resp.StatusCode)
	}
}

func TestLoginAuditOutcomesAndAuditFailureIsBestEffort(t *testing.T) {
	ms := newMemStore()
	a := &fakeAuth{tokens: &auth.Tokens{AccessToken: "secret-access", RefreshToken: "secret-refresh", User: &auth.Identity{UserID: "verified-u", Email: "a@example.com"}}}
	s := New(testAdminConfig(), a, ms, nil, nil, nil, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	resp, _ := postJSON(t, ts.URL+"/auth/login", `{"code":"SECRET-CODE"}`)
	if resp.StatusCode != http.StatusOK || len(ms.audits) != 1 || ms.auditActors[0] != "verified-u" {
		t.Fatalf("success audit status=%d actions=%v actors=%v", resp.StatusCode, ms.audits, ms.auditActors)
	}
	meta := ms.auditMetas[0]
	if meta["context"] != "cli" || meta["outcome"] != "success" || meta["reason"] != "authenticated" || meta["via"] != nil {
		t.Fatalf("unsafe or invalid login audit metadata: %#v", meta)
	}
	a.loginErr = auth.ErrUserDisabled
	resp, _ = postJSON(t, ts.URL+"/auth/login", `{"code":"SECRET-CODE"}`)
	if resp.StatusCode != http.StatusForbidden || len(ms.audits) != 2 || ms.auditActors[1] != "" {
		t.Fatalf("disabled login audit status=%d actions=%v actors=%v", resp.StatusCode, ms.audits, ms.auditActors)
	}
	if ms.auditMetas[1]["outcome"] != "failure" || ms.auditMetas[1]["reason"] != "user_disabled" || ms.auditMetas[1]["context"] != "cli" {
		t.Fatalf("disabled login metadata: %#v", ms.auditMetas[1])
	}
	a.loginErr = auth.ErrInvalidLoginCode
	before := len(ms.audits)
	if resp, _ := postJSON(t, ts.URL+"/auth/login", `{"code":"SECRET-CODE"}`); resp.StatusCode != http.StatusUnauthorized || len(ms.audits) != before+1 || ms.auditActors[before] != "" {
		t.Fatalf("invalid-code audit status=%d actors=%v actions=%v", resp.StatusCode, ms.auditActors, ms.audits)
	}
	encoded, _ := json.Marshal(ms.auditMetas)
	for _, secret := range []string{"SECRET-CODE", "secret-access", "secret-refresh"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("audit metadata leaked credential %q", secret)
		}
	}
	ms.auditErr = errors.New("audit backend secret detail")
	a.loginErr = auth.ErrUserDisabled
	if resp, _ := postJSON(t, ts.URL+"/auth/login", `{"code":"SECRET-CODE"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("audit failure changed login response: %d", resp.StatusCode)
	}
	// A successful exchange also remains successful when audit persistence fails.
	a.loginErr = nil
	if resp, _ := postJSON(t, ts.URL+"/auth/login", `{"code":"SECRET-CODE"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("audit failure changed successful login response: %d", resp.StatusCode)
	}
}

func TestDeviceGrantIsGone(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{})
	resp, out := postJSON(t, ts.URL+"/token", `{"grant_type":"device_code","device_code":"dc"}`)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "unsupported_grant_type" {
		t.Fatalf("device grant: status %d body %v", resp.StatusCode, out)
	}
	// The old device endpoint is not routed at all.
	dc, err := http.Post(ts.URL+"/device/code", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Body.Close()
	if dc.StatusCode != http.StatusNotFound && dc.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /device/code = %d, want 404", dc.StatusCode)
	}
}

func TestTokenEndpointRefreshReuse(t *testing.T) {
	ts := newTestServer(t, &fakeAuth{loginErr: auth.ErrReuseDetected})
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
		{auth.ErrReuseDetected, http.StatusUnauthorized},
		{auth.ErrInvalidToken, http.StatusUnauthorized},
		{auth.ErrUserDisabled, http.StatusForbidden},
		{errors.New("boom"), http.StatusBadGateway},
	}
	for _, tc := range cases {
		ts := newTestServer(t, &fakeAuth{loginErr: tc.err})
		resp, _ := postJSON(t, ts.URL+"/token", `{"grant_type":"refresh_token","refresh_token":"r"}`)
		if resp.StatusCode != tc.status {
			t.Errorf("err %v: got %d want %d", tc.err, resp.StatusCode, tc.status)
		}
	}
}
