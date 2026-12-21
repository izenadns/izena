package httpserver

import (
	"net/http"
	"strings"
)

// SPAFallback sends eligible browser navigation requests to the SPA handler.
// API, authentication, embedded OIDC, health, and metrics paths remain owned
// by their respective server routes even when an individual endpoint is
// unknown.
func SPAFallback(spa http.Handler) http.Handler {
	if spa == nil {
		spa = http.NotFoundHandler()
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if ownsPublicPath(request.URL.Path) || (request.Method != http.MethodGet && request.Method != http.MethodHead) {
			http.NotFound(writer, request)
			return
		}
		spa.ServeHTTP(writer, request)
	})
}

func ownsPublicPath(path string) bool {
	return hasPathPrefix(path, "/api") ||
		hasPathPrefix(path, "/auth") ||
		hasPathPrefix(path, "/health") ||
		hasPathPrefix(path, "/healthz") ||
		hasPathPrefix(path, "/readyz") ||
		hasPathPrefix(path, "/debug") ||
		hasPathPrefix(path, "/metrics") ||
		hasPathPrefix(path, "/token") ||
		hasPathPrefix(path, "/logout") ||
		hasPathPrefix(path, "/keys") ||
		hasPathPrefix(path, "/userinfo") ||
		hasPathPrefix(path, "/device") ||
		hasPathPrefix(path, "/callback") ||
		hasPathPrefix(path, "/approval") ||
		hasPathPrefix(path, "/static") ||
		hasPathPrefix(path, "/theme") ||
		path == "/robots.txt" ||
		hasPathPrefix(path, "/.well-known")
}

func hasPathPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}
