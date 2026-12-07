package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/pvk689/bastio/internal/api/adminui"
)

// RegisterUI mounts the static admin console. It deliberately lives at /ui/
// and not /admin/: every /admin/* route is rate-limited and returns JSON, so
// mixing static assets into that namespace would break both.
//
// The caller adds the single call to this function in Server.Handler.
func RegisterUI(mux *http.ServeMux) {
	assets := adminui.FS()
	files := http.StripPrefix("/ui/", http.FileServer(http.FS(assets)))

	// Go's ServeMux treats "GET" as matching HEAD too.
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /ui/", func(w http.ResponseWriter, r *http.Request) {
		setUISecurityHeaders(w)
		serveUI(w, r, assets, files)
	})
}

// uiCSP keeps the console same-origin only: no third-party script, frame or
// form target, and nobody may embed it (clickjacking). style-src allows inline
// styles because the framework sets style attributes at runtime.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"

func setUISecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", uiCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func serveUI(w http.ResponseWriter, r *http.Request, assets fs.FS, files http.Handler) {
	name := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/ui/"))
	name = strings.TrimPrefix(name, "/")
	if name == "." || name == "" {
		name = "index.html"
	}

	// Hash routing keeps every SPA route on the server as /ui/<something>, so
	// unknown paths fall back to index.html. A missing file under assets/ is a
	// real 404: serving HTML for a script URL only hides a stale deployment.
	// fs.FS.Open rejects invalid paths and traversal attempts for us.
	f, err := assets.Open(name)
	if err != nil {
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(w, r)
			return
		}
		serveIndex(w, r, assets)
		return
	}
	info, statErr := f.Stat()
	f.Close()
	if statErr != nil || info.IsDir() {
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(w, r)
			return
		}
		serveIndex(w, r, assets)
		return
	}

	if path.Dir(name) == "assets" {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	files.ServeHTTP(w, r)
}

func serveIndex(w http.ResponseWriter, _ *http.Request, assets fs.FS) {
	body, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		http.Error(w, "admin UI is not available", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
