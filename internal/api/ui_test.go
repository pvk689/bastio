package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pvk689/bastio/internal/api/adminui"
)

func uiMux() *http.ServeMux {
	mux := http.NewServeMux()
	RegisterUI(mux)
	return mux
}

func TestUIServesIndexAndAssets(t *testing.T) {
	mux := uiMux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ui/: status = %d, want 200", rec.Code)
	}
	index := rec.Body.String()
	if !strings.Contains(index, `id="root"`) {
		t.Fatalf("GET /ui/: missing app root in %q", index)
	}
	if strings.Contains(index, "BASTIO_ADMIN_TOKEN") {
		t.Fatal("GET /ui/: index leaked BASTIO_ADMIN_TOKEN")
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("GET /ui: status = %d, Location = %q; want 301 -> /ui/", rec.Code, rec.Header().Get("Location"))
	}

	assets, err := fs.Glob(adminui.FS(), "assets/*")
	if err != nil || len(assets) == 0 {
		t.Fatalf("no built assets embedded: %v", err)
	}
	for _, name := range assets {
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui/"+name, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /ui/%s: status = %d, want 200", name, rec.Code)
			continue
		}
		if strings.Contains(rec.Body.String(), "BASTIO_ADMIN_TOKEN") {
			t.Errorf("GET /ui/%s: asset leaked BASTIO_ADMIN_TOKEN", name)
		}
	}

	// No committed asset may contain a server-side secret.
	err = fs.WalkDir(adminui.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(adminui.FS(), name)
		if err != nil {
			return err
		}
		if strings.Contains(string(body), "BASTIO_ADMIN_TOKEN") {
			t.Errorf("embedded %s contains BASTIO_ADMIN_TOKEN", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUISPAFallback(t *testing.T) {
	mux := uiMux()
	for _, p := range []string{"/ui/users", "/ui/rules/123"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200 (SPA fallback)", p, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("GET %s: fallback did not serve index.html", p)
		}
	}
}

// a missing asset is a 404, not index.html served as a script.
func TestUIMissingAssetIs404(t *testing.T) {
	mux := uiMux()
	for _, p := range []string{"/ui/assets/does-not-exist.js", "/ui/assets/sub/missing.css"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("GET %s: served index.html for a missing asset", p)
		}
	}
}

// every UI response carries the hardening headers.
func TestUISecurityHeaders(t *testing.T) {
	mux := uiMux()
	assets, _ := fs.Glob(adminui.FS(), "assets/*")
	paths := append([]string{"/ui/", "/ui/users", "/ui/assets/missing.js"}, prefixAll("/ui/", assets)...)
	for _, p := range paths {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "object-src 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("GET %s: CSP %q lacks %q", p, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Errorf("GET %s: CSP allows unsafe script: %q", p, csp)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s: X-Content-Type-Options = %q", p, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("GET %s: Referrer-Policy = %q", p, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("GET %s: X-Frame-Options = %q", p, got)
		}
	}
}

func prefixAll(prefix string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = prefix + n
	}
	return out
}

// The shipped bundle must implement the Google authorization-code handoff:
// start at /auth/google/start?context=ui and redeem the ?login_code= callback
// at /admin/login. The removed RFC 8628 device flow must not come back.
func TestUILoginUsesGoogleAuthorizationCode(t *testing.T) {
	var bundle strings.Builder
	err := fs.WalkDir(adminui.FS(), "assets", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".js") {
			return err
		}
		body, err := fs.ReadFile(adminui.FS(), name)
		if err != nil {
			return err
		}
		bundle.Write(body)
		return nil
	})
	if err != nil {
		t.Fatalf("read embedded assets: %v", err)
	}
	js := bundle.String()
	for _, want := range []string{"/auth/google/start?context=ui", "login_code"} {
		if !strings.Contains(js, want) {
			t.Errorf("admin UI bundle lacks %q: the login page must use the Google flow", want)
		}
	}
	for _, gone := range []string{"/device/code", "verification_uri", "user_code"} {
		if strings.Contains(js, gone) {
			t.Errorf("admin UI bundle still references %q: the device flow was removed", gone)
		}
	}
}
