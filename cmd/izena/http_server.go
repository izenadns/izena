package main

import (
	"context"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/server"
	"github.com/izenadns/izena/internal/serviceaccount"
	"github.com/izenadns/izena/internal/webassets"
)

// net/http diagnostics can include arbitrary panic values and request data.
type serverErrorLog struct{ logger *slog.Logger }

func (w serverErrorLog) Write(message []byte) (int, error) {
	w.logger.Error("HTTP server error")
	return len(message), nil
}

type httpDependencies struct {
	Telemetry        *observability.Telemetry
	Authentication   http.Handler
	Readiness        *observability.Readiness
	Sessions         *session.Service
	Users            *identity.UserService
	Environments     environmentService
	Census           *census.Service
	Servers          *server.Service
	Zones            *dns.Service
	Audits           *audit.Service
	Groups           *group.Service
	GlobalAccounts   *serviceaccount.GlobalService
	PersonalTokens   *serviceaccount.PersonalTokenService
	Access           *access.Service
	Authorizer       *authz.RequestAuthorizer
	AdmissionLimiter *admission.Limiter
	PasswordPolicy   passwordPolicyConfig
	Bearer           bearerRequestAuthenticator
}

func newHTTPServer(cfg *config.Config, ctx context.Context, dependencies httpDependencies) *http.Server {
	spec := loadOpenAPIContract()
	router := chi.NewRouter()
	router.Use(observability.RouteScope)
	strictHandler := apiHandler{
		users:          dependencies.Users,
		servers:        dependencies.Servers,
		zones:          dependencies.Zones,
		environments:   dependencies.Environments,
		census:         dependencies.Census,
		audits:         dependencies.Audits,
		groups:         dependencies.Groups,
		globalAccounts: dependencies.GlobalAccounts,
		personalTokens: dependencies.PersonalTokens,
		access:         dependencies.Access,
		authorizer:     dependencies.Authorizer,
		passwordPolicy: dependencies.PasswordPolicy,
	}
	strictMiddlewares := []api.StrictMiddlewareFunc{strictSessionMiddleware(dependencies.Sessions, cfg.PublicURL, dependencies.Bearer, dependencies.Telemetry.Tracer())}
	if dependencies.Audits != nil {
		strictMiddlewares = []api.StrictMiddlewareFunc{strictAuditMiddleware(dependencies.Audits.Writer()), strictMiddlewares[0]}
	}
	invalidRequest := func(writer http.ResponseWriter, request *http.Request, _ error) {
		httpserver.WriteError(writer, request, problemError(http.StatusBadRequest, "invalid_request", "Invalid request"))
	}
	apiHandler := api.NewStrictHandlerWithOptions(strictHandler, strictMiddlewares, api.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  invalidRequest,
		ResponseErrorHandlerFunc: httpserver.WriteError,
	})
	api.HandlerWithOptions(apiHandler, api.ChiServerOptions{
		BaseURL: "/api/v1", BaseRouter: router, ErrorHandlerFunc: invalidRequest,
	})
	router.Get("/health/live", observability.LivenessHandler().ServeHTTP)
	router.Get("/health/ready", dependencies.Readiness.Handler().ServeHTTP)
	if dependencies.Authentication != nil {
		mountDexRoutes(router, dependencies.Authentication, cfg.PublicURL)
	}
	if dependencies.Sessions != nil {
		login := loginHandler(cfg, dependencies.Sessions, dependencies.Authentication)
		router.Get("/auth/login", login)
		router.Post("/auth/login", login)
		router.Get("/auth/callback", callbackHandler(cfg, dependencies.Sessions))
		router.Post("/auth/logout", logoutHandler(cfg, dependencies.Sessions))
	}
	spa := webassets.Handler()
	browser := httpserver.SPAFallback(spa)
	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			httpserver.WriteError(w, r, problemError(http.StatusNotFound, "not_found", "Not Found"))
			return
		}
		browser.ServeHTTP(w, r)
	})
	handler := openAPIValidationMiddlewareWithSpec(router, spec)
	if dependencies.Audits != nil {
		handler = auditMutationMiddleware(handler, dependencies.Audits.Writer(), dependencies.Sessions, dependencies.Bearer)
	}
	if cfg.HTTP.MaxRequestBodyBytes > 0 {
		downstream := handler
		handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			request.Body = http.MaxBytesReader(writer, request.Body, cfg.HTTP.MaxRequestBodyBytes)
			downstream.ServeHTTP(writer, request)
		})
	}
	handler = httpserver.AuthenticationAdmission(handler, dependencies.AdmissionLimiter, cfg.TrustedProxies)
	handler = httpserver.RequestID(handler)
	handler = observability.RequestLogger(slog.Default(), dependencies.Telemetry.Metrics())(handler)
	if telemetry := dependencies.Telemetry; telemetry != nil {
		handler = telemetry.HTTPMiddleware(handler, cfg.TrustedProxies...)
	}
	handler = httpserver.RequestBudget(handler, cfg.HTTP.WriteTimeout)
	handler = httpserver.SecurityHeaders(spa.ContentSecurityPolicy(), cfg.PublicURL)(handler)
	return &http.Server{
		Addr:     cfg.HTTP.Addr,
		ErrorLog: log.New(serverErrorLog{slog.Default()}, "", 0),
		Handler:  handler,
		BaseContext: func(net.Listener) context.Context {
			// Process cancellation initiates graceful shutdown. It must not cancel
			// requests before http.Server.Shutdown has had a chance to drain them.
			return context.WithoutCancel(ctx)
		},
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
	}
}
