package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
)

const browserFlowCookieSuffix = "izena_browser_flow"

func secureCookie(cfg *config.Config) bool {
	return strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://")
}

// isBrowserCSPPath keeps the browser application's CSP separate from Dex.
// Dex renders its own password and connector templates, so it must own a CSP
// compatible with those pages rather than inherit hashes from the SPA shell.
func isBrowserCSPPath(request *http.Request) bool {
	path := request.URL.Path
	switch path {
	case "/auth/login", "/auth/callback", "/auth/logout":
		return true
	case "/auth", "/token", "/keys", "/userinfo", "/token/introspect", "/logout", "/logout/callback", "/callback", "/approval", "/healthz", "/robots.txt", "/.well-known/openid-configuration", "/static", "/theme":
		return false
	}
	for _, prefix := range []string{"/auth/", "/callback/", "/static/", "/theme/"} {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	return true
}

// mountDexRoutes exposes the embedded issuer at the public origin. Keeping
// this list explicit prevents the embedded handler from claiming Izena's SPA
// root or unrelated application routes while publishing the endpoints
// used by the supported grants and browser UI.
func mountDexRoutes(router chi.Router, handler http.Handler) {
	for _, pattern := range []string{
		"/.well-known/openid-configuration",
		"/token",
		"/keys",
		"/userinfo",
		"/token/introspect",
		"/logout",
		"/logout/callback",
		"/auth",
		"/auth/*",
		"/callback",
		"/callback/*",
		"/approval",
		"/healthz",
		"/static",
		"/static/*",
		"/theme",
		"/theme/*",
		"/robots.txt",
	} {
		router.Handle(pattern, handler)
	}
}

func loginHandler(cfg *config.Config, sessions *session.Service) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		// Bind login state only after the browser is on the configured origin.
		// An alias otherwise strands host-only cookies on the initiating host.
		if origin, err := url.Parse(cfg.PublicURL); err == nil && origin.Host != "" && !strings.EqualFold(request.Host, origin.Host) {
			origin.Path, origin.RawPath, origin.RawQuery = request.URL.Path, request.URL.RawPath, request.URL.RawQuery
			http.Redirect(writer, request, origin.String(), http.StatusFound)
			return
		}
		writer.Header().Set("Cache-Control", "no-store")
		if mode := request.URL.Query().Get("initialize_browser_flow"); mode != "" {
			initializeBrowserFlow(writer, request, cfg, mode)
			return
		}
		if request.Method != http.MethodGet {
			writer.Header().Set("Allow", http.MethodGet)
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		browserFlow := browserFlowFromRequest(request, cfg)
		if browserFlow == "" {
			dex.ServeBrowserFlowInitialization(writer, request)
			return
		}
		returnPath := request.URL.Query().Get("return_to")
		start, err := sessions.BeginLogin(request.Context(), browserFlow, returnPath)
		if err != nil {
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		authorizationURL, err := url.Parse(start.URL)
		if err != nil || authorizationURL.Query().Get("state") == "" {
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		http.SetCookie(writer, &http.Cookie{ //nolint:gosec // insecure HTTP is allowed only for explicitly configured local development URLs
			Name:     loginStateCookieName(authorizationURL.Query().Get("state"), cfg),
			Value:    start.Binding,
			Path:     "/",
			MaxAge:   int(sessions.LoginStateTimeout() / time.Second),
			Secure:   secureCookie(cfg),
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(writer, request, start.URL, http.StatusFound)
	}
}

func callbackHandler(cfg *config.Config, sessions *session.Service) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		secure := secureCookie(cfg)
		state := request.URL.Query().Get("state")
		cookieName := loginStateCookieName(state, cfg)
		bindingCookie, err := request.Cookie(cookieName)
		http.SetCookie(writer, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, Secure: secure, HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // insecure HTTP is allowed only for explicitly configured local development URLs
		stateBinding := bindingCookieValue(bindingCookie, err)
		if state == "" || stateBinding == "" {
			slog.WarnContext(request.Context(), "OIDC callback rejected", "stage", "missing_state_binding")
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		browserFlow := browserFlowFromRequest(request, cfg)
		if browserFlow == "" {
			slog.WarnContext(request.Context(), "OIDC callback rejected", "stage", "browser_flow")
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		result, err := sessions.CompleteLogin(request.Context(), state, request.URL.Query().Get("code"), stateBinding, browserFlow, requestCookieValue(request, session.DexCookieName))
		if err != nil {
			stage := session.LoginFailureStage(err)
			if stage == "" {
				stage = "completion"
			}
			slog.WarnContext(request.Context(), "OIDC callback rejected", "stage", stage)
			http.Redirect(writer, request, "/session/ended?reason=authentication_failed", http.StatusFound)
			return
		}
		http.SetCookie(writer, &http.Cookie{Name: sessions.CookieName(), Value: result.Token, Path: "/", Secure: secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: max(1, int(time.Until(result.ExpiresAt)/time.Second))}) //nolint:gosec // insecure HTTP is allowed only for explicitly configured local development URLs
		redirectPath := result.ReturnPath
		if result.MustChangePassword {
			redirectPath = passwordChangeRedirectPath(result.ReturnPath)
		}
		http.Redirect(writer, request, redirectPath, http.StatusFound)
	}
}

func requestCookieValue(request *http.Request, name string) string {
	cookie, err := request.Cookie(name)
	return bindingCookieValue(cookie, err)
}

func bindingCookieValue(cookie *http.Cookie, err error) string {
	if err != nil || cookie == nil {
		return ""
	}
	return cookie.Value
}

func loginStateCookieName(state string, cfg *config.Config) string {
	hash := sha256.Sum256([]byte(state))
	prefix := "izena_login_state_"
	if secureCookie(cfg) {
		prefix = "__Host-" + prefix
	}
	return prefix + hex.EncodeToString(hash[:])
}

func browserFlowFromRequest(request *http.Request, cfg *config.Config) string {
	cookie, err := request.Cookie(browserFlowCookieName(cfg))
	if err != nil || !validBrowserFlow(cookie.Value) {
		return ""
	}
	return cookie.Value
}

func validBrowserFlow(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func ensureBrowserFlowCookie(writer http.ResponseWriter, request *http.Request, cfg *config.Config) {
	if browserFlowFromRequest(request, cfg) != "" {
		return
	}
	value := make([]byte, 32)
	rand.Read(value)
	encoded := base64.RawURLEncoding.EncodeToString(value)
	http.SetCookie(writer, &http.Cookie{Name: browserFlowCookieName(cfg), Value: encoded, Path: "/", MaxAge: 31536000, Secure: secureCookie(cfg), HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // random opaque identifier; insecure HTTP only for configured development
}

func browserFlowCookieName(cfg *config.Config) string {
	if secureCookie(cfg) {
		return "__Host-" + browserFlowCookieSuffix
	}
	return browserFlowCookieSuffix
}

func effectiveSessionCookieName(cfg *config.Config) string {
	if secureCookie(cfg) {
		return "__Host-izena_session"
	}
	return "izena_session"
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
		user, logoutErr := sessions.LogoutRequest(request)
		if user.ID != uuid.Nil {
			principal := authz.User(user.ID.String())
			observability.SetPrincipal(request.Context(), string(principal.Kind), principal.ID)
			if marker != nil {
				marker.actor = principal
			}
		}
		dexRevocationFailed := errors.Is(logoutErr, session.ErrDexRevocation)
		if logoutErr != nil && !dexRevocationFailed {
			httpserver.WriteError(writer, request, logoutErr)
			return
		}
		http.SetCookie(writer, &http.Cookie{Name: sessions.CookieName(), Value: "", Path: "/", MaxAge: -1, Secure: secureCookie(cfg), HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // insecure HTTP is allowed only for explicitly configured local development URLs
		http.SetCookie(writer, &http.Cookie{Name: session.DexCookieName, Value: "", Path: "/", MaxAge: -1, Secure: secureCookie(cfg), HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // explicitly configured development HTTP only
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
