// Package webui serves the embedded single-page application (contracts §7). The Vite build of
// web/ writes to internal/webui/dist/app/ (git-ignored); without it a placeholder page is served.
package webui

import (
	"bytes"
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed all:dist
var dist embed.FS

// Handler returns the SPA handler.
func Handler() http.Handler { return New(dist) }

// New serves the SPA from fsys, which must contain dist/placeholder.html and optionally
// dist/app/index.html with its assets.
func New(fsys fs.FS) http.Handler {
	app, err := fs.Sub(fsys, "dist/app")
	index, ierr := fs.ReadFile(fsys, "dist/app/index.html")
	if err != nil || ierr != nil {
		ph, _ := fs.ReadFile(fsys, "dist/placeholder.html")
		return &handler{index: ph}
	}
	return &handler{app: app, index: index}
}

type handler struct {
	app   fs.FS // nil when the UI is not built
	index []byte
}

var modTime = time.Now()

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if h.app != nil && p != "" && p != "index.html" {
		if b, err := fs.ReadFile(h.app, p); err == nil {
			if ct := mime.TypeByExtension(path.Ext(p)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			if strings.HasPrefix(p, "assets/") {
				// Vite file names contain a content hash
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			http.ServeContent(w, r, p, modTime, bytes.NewReader(b))
			return
		}
		if strings.HasPrefix(p, "assets/") || path.Ext(p) != "" && !strings.HasSuffix(p, ".html") {
			http.NotFound(w, r) // never answer a missing asset with index.html
			return
		}
	}
	// history routing: every other path gets index.html
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "index.html", modTime, bytes.NewReader(h.index))
}
