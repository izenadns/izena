package webassets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHandlerServesImmutableAssetsAndRevalidatableShell(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"assets/build/index.html":       &fstest.MapFile{Data: []byte("<html>shell</html>")},
		"assets/build/manifest.json":    &fstest.MapFile{Data: []byte("{}")},
		"assets/build/assets/app.js":    &fstest.MapFile{Data: []byte("console.log('app')")},
		"assets/build/assets/app.woff2": &fstest.MapFile{Data: []byte("font")},
		"assets/build/assets/logo.webp": &fstest.MapFile{Data: []byte("image")},
	})

	tests := []struct {
		name      string
		method    string
		path      string
		status    int
		cache     string
		bodyMatch string
	}{
		{name: "shell", method: http.MethodGet, path: "/", status: http.StatusOK, cache: "no-cache", bodyMatch: "shell"},
		{name: "deep link", method: http.MethodGet, path: "/missing/example.com", status: http.StatusOK, cache: "no-cache", bodyMatch: "shell"},
		{name: "bundle file", method: http.MethodGet, path: "/manifest.json", status: http.StatusOK, cache: "no-cache", bodyMatch: "{}"},
		{name: "hashed asset", method: http.MethodGet, path: "/assets/app.js", status: http.StatusOK, cache: "public, max-age=31536000, immutable", bodyMatch: "console.log"},
		{name: "font asset", method: http.MethodGet, path: "/assets/app.woff2", status: http.StatusOK, cache: "public, max-age=31536000, immutable", bodyMatch: "font"},
		{name: "image asset", method: http.MethodGet, path: "/assets/logo.webp", status: http.StatusOK, cache: "public, max-age=31536000, immutable", bodyMatch: "image"},
		{name: "asset root", method: http.MethodGet, path: "/assets", status: http.StatusNotFound},
		{name: "empty asset", method: http.MethodGet, path: "/assets/", status: http.StatusNotFound},
		{name: "unbuilt stylesheet", method: http.MethodGet, path: "/fonts.css", status: http.StatusNotFound},
		{name: "missing favicon", method: http.MethodGet, path: "/favicon.svg", status: http.StatusNotFound},
		{name: "parent directory", method: http.MethodGet, path: "/assets/../index.html", status: http.StatusNotFound},
		{name: "HEAD", method: http.MethodHead, path: "/", status: http.StatusOK, cache: "no-cache"},
		{name: "missing asset", method: http.MethodGet, path: "/assets/missing.js", status: http.StatusNotFound},
		{name: "unsafe navigation", method: http.MethodPost, path: "/somewhere", status: http.StatusNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), test.method, test.path, nil))
			if recorder.Code != test.status {
				t.Fatalf("status = %d, want %d", recorder.Code, test.status)
			}
			if got := recorder.Header().Get("Cache-Control"); got != test.cache {
				t.Fatalf("cache control = %q, want %q", got, test.cache)
			}
			if test.bodyMatch != "" && !strings.Contains(recorder.Body.String(), test.bodyMatch) {
				t.Fatalf("body = %q, want %q", recorder.Body.String(), test.bodyMatch)
			}
		})
	}
}

func TestHandlerReportsMissingBuildAssets(t *testing.T) {
	recorder := httptest.NewRecorder()
	NewHandler(fstest.MapFS{}).ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("cache control = %q, want no-store", got)
	}
}

func TestHandlerCSPAllowsSameOriginScriptsWithoutInlineExecution(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"assets/build/index.html": &fstest.MapFile{Data: []byte(`<html><script type="module" src="/assets/app.js"></script></html>`)},
	})
	policy := handler.ContentSecurityPolicy()
	if !strings.Contains(policy, "script-src 'self';") {
		t.Fatalf("content security policy = %q, want same-origin script loading", policy)
	}
	if strings.Contains(policy, "'unsafe-inline'") || strings.Contains(policy, "*") {
		t.Fatalf("content security policy = %q, want no broad script allowance", policy)
	}
}
