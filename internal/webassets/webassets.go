// Package webassets serves the static SPA embedded in the Go
// application binary. It never runs a browser build or a Node.js server.
package webassets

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

const (
	buildDirectory = "assets/build"
	shellFile      = "index.html"
	browserCSP     = "base-uri 'self'; connect-src 'self'; default-src 'self'; font-src 'self' data:; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'"
)

// files includes a committed marker before the browser build runs. make build
// materializes assets/build before compiling the production binary.
//
//go:embed all:assets
var files embed.FS

// Handler serves the assets embedded in the current binary.
func Handler() *AssetHandler {
	return NewHandler(files)
}

// NewHandler creates an SPA asset handler from an embedded or test file
// system. The handler returns a service-unavailable response when the browser
// build has not been materialized, preventing a development mistake from
// looking like a valid application page.
func NewHandler(source fs.FS) *AssetHandler {
	assets, err := fs.Sub(source, buildDirectory)
	if err != nil {
		return &AssetHandler{}
	}
	_, err = fs.ReadFile(assets, shellFile)
	if err != nil {
		return &AssetHandler{}
	}
	return &AssetHandler{assets: assets}
}

// AssetHandler serves the immutable browser build.
type AssetHandler struct {
	assets fs.FS
}

// ContentSecurityPolicy permits same-origin assets without inline scripts.
func (handler *AssetHandler) ContentSecurityPolicy() string {
	return browserCSP
}

func (handler *AssetHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if handler.assets == nil {
		unavailableHandler().ServeHTTP(writer, request)
		return
	}
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		http.NotFound(writer, request)
		return
	}

	name := requestedAssetName(request.URL.Path)
	if name != "" {
		if info, err := fs.Stat(handler.assets, name); err == nil && !info.IsDir() {
			handler.serveFile(writer, request, name, strings.HasPrefix(name, "assets/"))
			return
		}
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(writer, request)
			return
		}
	}

	handler.serveFile(writer, request, shellFile, false)
}

func requestedAssetName(requestPath string) string {
	return strings.TrimPrefix(path.Clean("/"+requestPath), "/")
}

func (handler *AssetHandler) serveFile(writer http.ResponseWriter, request *http.Request, name string, immutable bool) {
	contents, err := fs.ReadFile(handler.assets, name)
	if err != nil {
		http.NotFound(writer, request)
		return
	}
	if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
		writer.Header().Set("Content-Type", contentType)
	}
	if immutable {
		writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		writer.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(writer, request, path.Base(name), time.Time{}, bytes.NewReader(contents))
}

func unavailableHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		http.Error(writer, "web application assets are unavailable", http.StatusServiceUnavailable)
	})
}
