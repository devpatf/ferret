package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, p string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
	return rec
}

func TestPlaceholder(t *testing.T) {
	h := New(fstest.MapFS{"dist/placeholder.html": {Data: []byte("UI not built")}})
	for _, p := range []string{"/", "/targets", "/assets/x.js"} {
		if rec := get(h, p); rec.Code != 200 || !strings.Contains(rec.Body.String(), "UI not built") {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
	}
	// the real embedded FS has the placeholder at least
	if rec := get(Handler(), "/login"); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
}

func TestSPA(t *testing.T) {
	h := New(fstest.MapFS{
		"dist/placeholder.html":       {Data: []byte("placeholder")},
		"dist/app/index.html":         {Data: []byte("<html>app</html>")},
		"dist/app/assets/main-abc.js": {Data: []byte("console.log(1)")},
		"dist/app/favicon.svg":        {Data: []byte("<svg/>")},
	})
	rec := get(h, "/sessions/s_123")
	if rec.Code != 200 || rec.Body.String() != "<html>app</html>" || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("history routing: %d %q %q", rec.Code, rec.Body, rec.Header())
	}
	rec = get(h, "/assets/main-abc.js")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("asset: %d %v", rec.Code, rec.Header())
	}
	if rec = get(h, "/assets/missing.js"); rec.Code != 404 {
		t.Fatalf("missing asset: %d", rec.Code)
	}
	if rec = get(h, "/favicon.svg"); rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("root file: %d", rec.Code)
	}
	if rec = get(h, "/../../etc/passwd"); rec.Body.String() != "<html>app</html>" {
		t.Fatal("path traversal")
	}
}
