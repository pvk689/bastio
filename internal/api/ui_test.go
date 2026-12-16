package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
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

// The admin bundle must stay self-contained under the same-origin CSP: no
// inline scripts or style blocks, no remote script/style/font references, and
// every local asset referenced from index.html or CSS must exist in the
// embedded dist. The JS bundle may only contain the known non-fetched runtime
// metadata URLs from React (error docs), SVG/XML namespaces and Motion's error
// docs; any other remote URL, protocol-relative URL, remote import or remote
// network/script target fails the test.
func TestUIShipsSelfContainedAssets(t *testing.T) {
	indexBytes, err := fs.ReadFile(adminui.FS(), "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	index := string(indexBytes)

	if regexp.MustCompile(`(?i)<style\b`).MatchString(index) {
		t.Error("index.html has an inline <style> block; styles must load from the self-hosted bundle")
	}
	scriptTags := regexp.MustCompile(`(?i)<script\b[^>]*>`).FindAllString(index, -1)
	if len(scriptTags) == 0 {
		t.Fatal("index.html has no script tag to load the app bundle")
	}
	srcAttrRe := regexp.MustCompile(`(?i)\bsrc\s*=`)
	for _, tag := range scriptTags {
		if !srcAttrRe.MatchString(tag) {
			t.Errorf("index.html has an inline script tag under script-src 'self': %q", tag)
		}
	}
	if regexp.MustCompile(`(?i)(?:https?:)?//[a-z0-9]`).MatchString(index) {
		t.Errorf("index.html references a remote or protocol-relative URL: %q", index)
	}

	attrRe := regexp.MustCompile(`(?i)(?:^|\s)(?:src|href|poster|action|data)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	attrMatches := attrRe.FindAllStringSubmatch(index, -1)
	if len(attrMatches) == 0 {
		t.Fatal("index.html has no src/href attributes to verify")
	}
	for _, match := range attrMatches {
		ref := ""
		for _, group := range match[1:] {
			if group != "" {
				ref = group
				break
			}
		}
		ref = strings.TrimSpace(ref)
		if ref == "" {
			t.Errorf("index.html has an empty asset reference in %q", match[0])
			continue
		}
		if strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "#") {
			continue
		}
		if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "//") {
			t.Errorf("index.html references remote asset %q", ref)
			continue
		}
		name := path.Clean(strings.TrimPrefix(ref, "./"))
		if _, err := fs.Stat(adminui.FS(), name); err != nil {
			t.Errorf("index.html references missing asset %q: %v", ref, err)
		}
	}

	urlRe := regexp.MustCompile(`url\(([^)]+)\)`)
	cssCount, jsCount, urlCount := 0, 0, 0
	err = fs.WalkDir(adminui.FS(), "assets", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		body, readErr := fs.ReadFile(adminui.FS(), name)
		if readErr != nil {
			return readErr
		}
		switch {
		case strings.HasSuffix(name, ".css"):
			cssCount++
			css := string(body)
			if regexp.MustCompile(`(?i)@import\b`).MatchString(css) {
				t.Errorf("CSS %s uses @import: bundle must be self-contained", name)
			}
			for _, match := range urlRe.FindAllStringSubmatch(css, -1) {
				urlCount++
				ref := strings.Trim(strings.TrimSpace(match[1]), `"'`)
				if strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "#") {
					continue
				}
				if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "//") {
					t.Errorf("CSS %s references remote asset %q", name, ref)
					continue
				}
				target := path.Clean(path.Join(path.Dir(name), ref))
				if _, statErr := fs.Stat(adminui.FS(), target); statErr != nil {
					t.Errorf("CSS %s references missing asset %q: %v", name, ref, statErr)
				}
			}
		case strings.HasSuffix(name, ".js"):
			jsCount++
			js := string(body)
			for _, match := range regexp.MustCompile(`(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s"'<>)\\]*`).FindAllString(js, -1) {
				if !isAllowedRuntimeURL(match) {
					t.Errorf("JS %s references remote or protocol-relative URL %q", name, match)
				}
			}
			contexts := []struct {
				desc string
				re   *regexp.Regexp
			}{
				{"remote import", regexp.MustCompile(`(?i)(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s*)\s*["'\x60]\s*(?:https?:)?//`)},
				{"remote network call", regexp.MustCompile(`(?i)\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|importScripts|sendBeacon)\b[^;\n]{0,200}["'\x60]\s*(?:https?:)?//`)},
				{"remote script source", regexp.MustCompile(`(?i)(?:\.src\s*=\s*|\bsrc\s*:\s*)["'\x60]\s*(?:https?:)?//`)},
				{"remote script element", regexp.MustCompile(`(?i)createElement\s*\(\s*["'\x60]script["'\x60]\s*\)[^;\n]{0,200}["'\x60]\s*(?:https?:)?//`)},
			}
			for _, ctx := range contexts {
				if ctx.re.MatchString(js) {
					t.Errorf("JS %s contains a %s reference", name, ctx.desc)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if cssCount == 0 {
		t.Error("no built CSS asset found to verify")
	}
	if jsCount == 0 {
		t.Error("no built JS asset found to verify")
	}
	if urlCount == 0 {
		t.Error("no CSS url() references found: self-hosted font verification would be a false pass")
	}
}

// isAllowedRuntimeURL lists the only remote URL literals allowed in the JS
// bundle: runtime error/documentation text and XML namespace identifiers that
// are never fetched or used as asset locations.
func isAllowedRuntimeURL(raw string) bool {
	allowed := []string{
		"https://react.dev/errors/",
		"https://react.dev/reference/",
		"http://www.w3.org/",
		"https://www.w3.org/",
		"https://motion.dev/troubleshooting/",
	}
	for _, prefix := range allowed {
		if strings.HasPrefix(raw, prefix) {
			return true
		}
	}
	return false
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

// Audit rows expose one Details action that opens the audit drawer. The old
// inline "Show details" metadata toggle and Open label must not come back.
func TestUIAuditRowHasSingleDetailsAction(t *testing.T) {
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
	for _, want := range []string{"Details for ", "View audit details for "} {
		if !strings.Contains(js, want) {
			t.Errorf("admin UI bundle lacks audit details action copy %q", want)
		}
	}
	for _, gone := range []string{
		"Show details",
		"Hide details",
		"Show metadata",
		"Hide metadata",
		"Open full event details",
	} {
		if strings.Contains(js, gone) {
			t.Errorf("admin UI bundle still contains removed audit row copy %q", gone)
		}
	}
}

func TestUIAuditShowsLoginContextInActorSource(t *testing.T) {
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
	for _, want := range []string{"CLI login", "Admin UI login", "Unknown login context", "Unknown actor"} {
		if !strings.Contains(js, want) {
			t.Errorf("admin UI bundle missing audit label %q", want)
		}
	}
	if strings.Contains(js, "System / internal") {
		t.Error("anonymous actor should not be represented as System / internal")
	}
}

// Normal UI copy must stay free of internal auth mechanics. Technical notes
// about the admin email allowlist, one-time codes, redirects, tab-scoped
// tokens and disk storage belong in the docs, not on the login or app chrome.
func TestUICopyOmitsAuthMechanics(t *testing.T) {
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
	for _, want := range []string{"Bastio Admin Console", "Sign in with Google", "Secure access administration."} {
		if !strings.Contains(js, want) {
			t.Errorf("admin UI bundle lacks login copy %q", want)
		}
	}
	for _, gone := range []string{
		"BASTIO_ADMIN_EMAILS",
		"You will be redirected to Google",
		"one-time code",
		"kept in this browser tab only",
		"never written to disk",
		"Admin token is kept in this tab only",
		"Clear the admin token from this tab",
		"The control plane did not return an admin token.",
	} {
		if strings.Contains(js, gone) {
			t.Errorf("admin UI bundle still shows internal auth copy %q", gone)
		}
	}
}
