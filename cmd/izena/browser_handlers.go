package main

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
	"golang.org/x/oauth2"
)

func secureCookie(cfg *config.Config) bool {
	return strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://")
}

// Publish only the embedded issuer endpoints used by the supported grants and UI.
var dexRoutes = [...]string{
	"/.well-known/openid-configuration", "/keys", "/token", "/token/introspect",
	"/auth", "/auth/local", "/auth/local/login", "/auth/oidc", "/auth/ldap", "/auth/ldap/login", "/callback",
	"/userinfo", "/approval", "/logout", "/logout/callback",
	"/static/browser-flow.js", "/static/main.css", "/theme/styles.css", "/robots.txt",
}

func mountDexRoutes(router chi.Router, handler http.Handler, publicURL string) {
	issuer := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// Token and UserInfo requests use client credentials or a bearer token.
		client := request.URL.Path == "/token" || request.URL.Path == "/token/introspect" || request.URL.Path == "/userinfo"
		if request.Method == http.MethodPost && !client && !httpserver.IsSameOrigin(request, publicURL) {
			httpserver.WriteError(writer, request, session.ErrCSRF)
			return
		}
		handler.ServeHTTP(writer, request)
	})
	for _, pattern := range dexRoutes {
		router.Handle(pattern, issuer)
	}
}

func loginHandler(cfg *config.Config, sessions *session.Service, issuer http.Handler) http.HandlerFunc {
	origin, originErr := url.Parse(cfg.PublicURL)
	flowCookie := browserFlowCookieName(cfg)
	return func(writer http.ResponseWriter, request *http.Request) {
		// Bind login state only after the browser is on the configured origin.
		// An alias otherwise strands host-only cookies on the initiating host.
		if originErr == nil && origin.Host != "" && !strings.EqualFold(request.Host, origin.Host) {
			redirect := *origin
			redirect.Path, redirect.RawPath, redirect.RawQuery = request.URL.Path, request.URL.RawPath, request.URL.RawQuery
			http.Redirect(writer, request, redirect.String(), http.StatusFound)
			return
		}
		if request.Method == http.MethodPost {
			if !httpserver.IsSameOrigin(request, cfg.PublicURL) {
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			if !session.ValidBrowserFlow(requestCookieValue(request, flowCookie)) {
				setBrowserCookie(writer, cfg, flowCookie, oauth2.GenerateVerifier(), 31536000)
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		browserFlow := requestCookieValue(request, flowCookie)
		location, err := sessions.BeginLogin(request.Context(), browserFlow, request.URL.Query().Get("return_to"))
		if errors.Is(err, session.ErrInvalidState) {
			if issuer == nil {
				http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
				return
			}
			// Render Dex's home template with no cookies before binding a browser flow.
			issuer.ServeHTTP(writer, httptest.NewRequestWithContext(request.Context(), http.MethodGet, "/", nil))
			return
		}
		if err != nil {
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		http.Redirect(writer, request, location, http.StatusFound) //nolint:gosec // The configured Dex OAuth client builds the authorization URL.
	}
}

func callbackHandler(cfg *config.Config, sessions *session.Service) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Referrer-Policy", "no-referrer")
		query := request.URL.Query()
		result, err := sessions.CompleteLogin(request.Context(), query.Get("state"), query.Get("code"),
			requestCookieValue(request, browserFlowCookieName(cfg)), requestCookieValue(request, sessions.CookieName()))
		if err != nil {
			slog.WarnContext(request.Context(), "OIDC callback rejected")
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		redirectPath := result.ReturnPath
		if result.MustChangePassword {
			redirectPath = passwordChangeRedirectPath(result.ReturnPath)
		}
		http.Redirect(writer, request, redirectPath, http.StatusFound)
	}
}

func requestCookieValue(request *http.Request, name string) string {
	cookie, err := request.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func setBrowserCookie(writer http.ResponseWriter, cfg *config.Config, name, value string, maxAge int) {
	http.SetCookie(writer, &http.Cookie{ //nolint:gosec // Insecure HTTP is allowed only for explicitly configured local development URLs.
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: secureCookie(cfg), HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func browserFlowCookieName(cfg *config.Config) string {
	if secureCookie(cfg) {
		return "__Host-izena_browser_flow"
	}
	return "izena_browser_flow"
}

func passwordChangeRedirectPath(returnPath string) string {
	return "/session/password-change?" + url.Values{"redirect": []string{returnPath}}.Encode()
}

func logoutHandler(cfg *config.Config, sessions *session.Service) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		marker, _ := request.Context().Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
		if marker != nil {
			marker.input = audit.Input{Action: audit.ActionSessionLogout, ResourceType: "session"}
			marker.authenticationAttempted = true
		}
		if !httpserver.IsSameOrigin(request, cfg.PublicURL) {
			httpserver.WriteError(writer, request, session.ErrCSRF)
			return
		}
		user, logoutErr := sessions.Logout(request.Context(), requestCookieValue(request, sessions.CookieName()),
			requestCookieValue(request, browserFlowCookieName(cfg)), csrfToken(request))
		if user.ID != uuid.Nil {
			principal := authz.User(user.ID)
			observability.SetPrincipal(request.Context(), string(principal.Kind), principal.ID.String())
			if marker != nil {
				marker.actor = principal
			}
		}
		dexRevocationFailed := errors.Is(logoutErr, session.ErrDexRevocation)
		if logoutErr != nil && !dexRevocationFailed {
			httpserver.WriteError(writer, request, logoutErr)
			return
		}
		setBrowserCookie(writer, cfg, sessions.CookieName(), "", -1)
		if dexRevocationFailed {
			const code = "dex_revocation_failed"
			if marker != nil {
				marker.errorCode = code
			}
			httpserver.WriteError(writer, request, problemError(http.StatusServiceUnavailable, code, "Signed out of Izena. Dex could not end its session."))
			return
		}
		http.Redirect(writer, request, "/session/ended?reason=signed_out", http.StatusSeeOther)
	}
}
