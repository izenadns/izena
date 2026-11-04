package main

import (
	"net/http"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/httpserver"
)

// Initialization creates no OIDC state. A browser-held origin-wide lock
// serializes cookie creation before the ordinary login handler binds state.
func initializeBrowserFlow(writer http.ResponseWriter, request *http.Request, cfg *config.Config, mode string) {
	if !httpserver.IsSameOrigin(request, cfg.PublicURL) {
		writer.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case mode == "create" && request.Method == http.MethodPost:
		ensureBrowserFlowCookie(writer, request, cfg)
	case mode == "check" && request.Method == http.MethodGet:
		if browserFlowFromRequest(request, cfg) == "" {
			writer.WriteHeader(http.StatusConflict)
			return
		}
	default:
		writer.Header().Set("Allow", "GET, POST")
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}
