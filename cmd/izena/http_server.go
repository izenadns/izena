package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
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

type httpDependencies struct {
	Metrics          *observability.Metrics
	Tracing          *observability.Tracing
	Authentication   *dex.Runtime
	Readiness        *observability.Readiness
	Sessions         *session.Service
	PasswordChange   *identity.PasswordChangeService
	Users            *identity.UserService
	Environments     environmentService
	Servers          *server.Service
	Zones            *dns.Service
	Audits           *audit.Service
	Groups           *group.Service
	GlobalAccounts   *serviceaccount.GlobalService
	GlobalTokens     *serviceaccount.GlobalTokenService
	PersonalTokens   *serviceaccount.PersonalTokenService
	Access           *access.Service
	Authorizer       *authz.RequestAuthorizer
	AdmissionLimiter *admission.Limiter
	PasswordPolicy   passwordPolicyConfig
	Bearer           bearerRequestAuthenticator
}

func newHTTPServer(cfg *config.Config, ctx context.Context, dependencies httpDependencies) *http.Server {
	spec := loadOpenAPIContract()
	authenticationPolicies, err := buildAuthenticationPolicies(spec)
	if err != nil {
		panic(fmt.Sprintf("build OpenAPI authentication policies: %v", err))
	}
	router := chi.NewRouter()
	router.Use(observability.RouteScope)
	strictHandler := apiHandler{
		sessions:       dependencies.Sessions,
		passwordChange: dependencies.PasswordChange,
		users:          dependencies.Users,
		servers:        dependencies.Servers,
		zones:          dependencies.Zones,
		environments:   dependencies.Environments,
		audits:         dependencies.Audits,
		groups:         dependencies.Groups,
		globalAccounts: dependencies.GlobalAccounts,
		globalTokens:   dependencies.GlobalTokens,
		personalTokens: dependencies.PersonalTokens,
		access:         dependencies.Access,
		authorizer:     dependencies.Authorizer,
		passwordPolicy: dependencies.PasswordPolicy,
	}
	strictMiddlewares := []api.StrictMiddlewareFunc{strictSessionMiddleware(authenticationPolicies, dependencies.Sessions, cfg.PublicURL, dependencies.Bearer, dependencies.Tracing.Tracer())}
	if dependencies.Audits != nil {
		strictMiddlewares = []api.StrictMiddlewareFunc{strictAuditMiddleware(dependencies.Audits.Writer()), strictMiddlewares[0]}
	}
	apiHandler := api.NewStrictHandlerWithOptions(strictHandler, strictMiddlewares, api.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(writer http.ResponseWriter, request *http.Request, _ error) {
			httpserver.WriteError(writer, request, problemError(http.StatusBadRequest, "invalid_request", "Invalid request"))
		},
		ResponseErrorHandlerFunc: func(writer http.ResponseWriter, request *http.Request, err error) {
			httpserver.WriteError(writer, request, err)
		},
	})
	api.HandlerWithOptions(apiHandler, api.ChiServerOptions{BaseURL: "/api/v1", BaseRouter: router})
	router.Get("/health/live", observability.LivenessHandler().ServeHTTP)
	if dependencies.Readiness != nil {
		router.Get("/health/ready", dependencies.Readiness.Handler().ServeHTTP)
	} else {
		router.Get("/health/ready", observability.NewReadiness().Handler().ServeHTTP)
	}
	metrics := dependencies.Metrics
	if !cfg.Metrics.Enabled {
		metrics = nil
	}
	if metrics != nil {
		router.Handle("/metrics", metrics.Handler())
	}
	if dependencies.Authentication != nil {
		dexHandler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			handler, err := dependencies.Authentication.Handler()
			if err != nil {
				http.Error(writer, "not ready", http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(writer, request)
		})
		mountDexRoutes(router, dexHandler)
	}
	if dependencies.Sessions != nil {
		router.Get("/auth/login", loginHandler(cfg, dependencies.Sessions))
		router.Post("/auth/login", loginHandler(cfg, dependencies.Sessions))
		router.Get("/auth/callback", callbackHandler(cfg, dependencies.Sessions))
		router.Post("/auth/logout", logoutHandler(cfg, dependencies.Sessions))
	}
	spa := webassets.Handler()
	router.NotFound(httpserver.SPAFallback(spa).ServeHTTP)
	handler := http.Handler(router)
	handler = openAPIValidationMiddlewareWithSpec(handler, spec)
	if dependencies.Audits != nil {
		handler = auditMutationMiddleware(handler, dependencies.Audits.Writer(), auditRequestAuthenticator(authenticationPolicies, dependencies.Sessions, dependencies.Bearer))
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
	if tracing := dependencies.Tracing; tracing != nil {
		handler = tracing.HTTPMiddleware(handler)
	}
	handler = observability.RequestLogger(slog.Default(), metrics)(handler)
	handler = httpserver.RequestBudget(handler, cfg.HTTP.WriteTimeout)
	handler = httpserver.SecurityHeaders(spa.ContentSecurityPolicy(), cfg.PublicURL, isBrowserCSPPath)(handler)
	return &http.Server{
		Addr:    cfg.HTTP.Addr,
		Handler: handler,
		BaseContext: func(net.Listener) context.Context {
			// Process cancellation initiates graceful shutdown; it must not cancel
			// requests before http.Server.Shutdown has had a chance to drain them.
			return context.WithoutCancel(ctx)
		},
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
	}
}
