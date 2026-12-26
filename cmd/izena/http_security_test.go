package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/webassets"
)

func TestLoginUsesPublicOriginBeforeCreatingBrowserState(t *testing.T) {
	const destination = "/identities?tab=groups"
	path := "/auth/login?return_to=" + url.QueryEscape(destination)
	for _, test := range []struct {
		origin, alias, prefix string
		secure                bool
	}{
		{"https://app.example.test", "https://alias.example.test", "__Host-", true},
		{"http://localhost:8080", "http://127.0.0.1:8080", "", false},
	} {
		t.Run(test.origin, func(t *testing.T) {
			browser, sessions := newSecurityTestBrowser(t, test.origin)
			cfg := &config.Config{PublicURL: test.origin}
			login := loginHandler(cfg, sessions, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			alias := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.alias+path, nil)
			alias.Header.Set("X-Forwarded-Host", "other.example.test")
			response := httptest.NewRecorder()
			login.ServeHTTP(response, alias)
			if response.Code != http.StatusFound || response.Header().Get("Location") != cfg.PublicURL+path || len(response.Result().Cookies()) != 0 {
				t.Fatal("login did not reach the configured origin before binding state")
			}
			canonical := httptest.NewRequestWithContext(t.Context(), http.MethodGet, response.Header().Get("Location"), nil)
			response = httptest.NewRecorder()
			login.ServeHTTP(response, canonical)
			if response.Code != http.StatusOK || len(response.Result().Cookies()) != 0 || browser.loginPath != "" {
				t.Fatal("canonical login did not wait for browser initialization")
			}
			init := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login", nil)
			init.Header.Set("Origin", cfg.PublicURL)
			init.Header.Set("Forwarded", "proto=https;host=other.example.test")
			init.Header.Set("X-Forwarded-Host", "other.example.test")
			init.Header.Set("X-Forwarded-Proto", "https")
			response = httptest.NewRecorder()
			login.ServeHTTP(response, init)
			cookies := response.Result().Cookies()
			if response.Code != http.StatusNoContent || len(cookies) != 1 {
				t.Fatal("expected only a browser flow cookie")
			}
			flow := cookies[0]
			if flow.Value == "" || flow.Name != test.prefix+"izena_browser_flow" || !flow.HttpOnly || flow.Secure != test.secure || flow.Path != "/" ||
				flow.Domain != "" || flow.SameSite != http.SameSiteLaxMode || sessions.CookieName() != test.prefix+"izena_session" {
				t.Fatal("cookie policy did not follow the public origin")
			}
			canonical.Header = init.Header.Clone()
			canonical.AddCookie(flow)
			response = httptest.NewRecorder()
			login.ServeHTTP(response, canonical)
			location, err := url.Parse(response.Header().Get("Location"))
			if response.Code != http.StatusFound || err != nil || location.Query().Get("state") == "" ||
				len(response.Result().Cookies()) != 0 || browser.loginPath != destination {
				t.Fatal("initialized login did not bind the intended destination to authorization state")
			}
		})
	}
}

func TestPasswordGateRequiresMatchingOperation(t *testing.T) {
	const publicURL = "https://app.example.test"
	browser, sessions := newSecurityTestBrowser(t, publicURL)
	browser.user.MustChangePassword = true
	called := 0
	next := func(ctx context.Context, writer http.ResponseWriter, _ *http.Request, _ any) (any, error) {
		browser, ok := session.BrowserSessionFromContext(ctx)
		principal, authorized := requestPrincipal(ctx)
		if !ok || !authorized || principal != authz.User(browser.User.ID) || !browser.User.MustChangePassword {
			t.Fatal("middleware did not pass the password-gated browser principal")
		}
		called++
		writer.WriteHeader(http.StatusOK)
		return nil, nil
	}
	serve := func(operation string, request *http.Request) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler := strictSessionMiddleware(sessions, publicURL, nil, nil)(next, operation)
		request = matchedTestRequest(t, request)
		if _, err := handler(request.Context(), recorder, request, nil); err != nil {
			httpserver.WriteError(recorder, request, err)
		}
		return recorder
	}

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/session", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	assertProblem(t, serve("ListUsers", request), http.StatusUnauthorized, "authentication_required")
	recorder := serve("GetSession", request)
	if recorder.Code != http.StatusOK || called != 1 {
		t.Fatalf("session status = %d, handler calls = %d, want allowed session read", recorder.Code, called)
	}

	request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/users/me/password", nil)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret))
	request.Header.Set("Origin", publicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	recorder = serve("ChangeMyPassword", request)
	if recorder.Code != http.StatusOK || called != 2 {
		t.Fatalf("password change status = %d, handler calls = %d, want allowed mutation", recorder.Code, called)
	}
}

func TestHTTPServerAppliesBrowserResponseHeaders(t *testing.T) {
	const origin = "https://app.example.test"
	cfg := &config.Config{PublicURL: origin, Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	browser, sessions := newSecurityTestBrowser(t, origin)
	server := newHTTPServer(cfg, t.Context(), httpDependencies{
		Sessions: sessions, Users: newSessionTestUsers(t, browser),
		Authentication: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	})
	// Backend-only builds serve 503 until the browser bundle is embedded.
	shell := httptest.NewRecorder()
	webassets.Handler().ServeHTTP(shell, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	for _, test := range []struct {
		path   string
		status int
	}{
		{"/", shell.Code},
		{"/session/password-change", shell.Code},
		{"/session/ended", shell.Code},
		{"/api/v1/system/version", http.StatusOK},
		{"/api/v1/session", http.StatusOK},
		{"/auth/login?return_to=%2F", http.StatusOK},
		{"/auth/callback", http.StatusFound},
		{"/auth/logout", http.StatusSeeOther},
	} {
		t.Run(test.path, func(t *testing.T) {
			path := test.path
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+path, nil)
			request.Header.Set("Origin", "https://other.example.test")
			if path == "/auth/logout" {
				request.Method = http.MethodPost
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret))
				request.Header.Set("Forwarded", "proto=https;host=app.example.test")
				request.Header.Set("X-Forwarded-Host", "app.example.test")
				request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
				denied := httptest.NewRecorder()
				server.Handler.ServeHTTP(denied, request)
				assertProblem(t, denied, http.StatusForbidden, "csrf_failed")
				// The same flow and CSRF proof must still work at the configured origin.
				request.Header.Set("Origin", origin)
			} else {
				request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			}
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("HTTP %d on %s, want %d", response.Code, path, test.status)
			}
			headers := response.Header()
			if policy := headers.Get("Content-Security-Policy"); policy == "" || strings.Contains(policy, "*") || strings.Contains(policy, "'unsafe-inline'") {
				t.Fatal("expected an explicit browser content policy")
			}
			referrer := "same-origin"
			if path == "/auth/callback" {
				referrer = "no-referrer"
			}
			for key, want := range map[string]string{
				"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
				"Referrer-Policy": referrer, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
				"Strict-Transport-Security": "max-age=63072000", "Access-Control-Allow-Origin": "",
			} {
				if got := headers.Get(key); got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
			if (strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/auth/")) && headers.Get("Cache-Control") != "no-store" {
				t.Fatal("expected a non-cacheable response")
			}
		})
	}
}

func TestMountDexRoutesKeepsApplicationAuthRoutesExact(t *testing.T) {
	const origin = "https://app.example.test"
	router := chi.NewRouter()
	mountDexRoutes(router, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	}), origin)
	router.Get("/auth/login", func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
	})
	router.Get("/auth/callback", func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusCreated)
	})

	for _, test := range []struct {
		path       string
		wantStatus int
	}{
		{path: "/auth", wantStatus: http.StatusTeapot},
		{path: "/auth/local/login", wantStatus: http.StatusTeapot},
		{path: "/.well-known/openid-configuration", wantStatus: http.StatusTeapot},
		{path: "/token", wantStatus: http.StatusTeapot},
		{path: "/keys", wantStatus: http.StatusTeapot},
		{path: "/userinfo", wantStatus: http.StatusTeapot},
		{path: "/healthz", wantStatus: http.StatusNotFound},
		{path: "/device/code", wantStatus: http.StatusNotFound},
		{path: "/callback", wantStatus: http.StatusTeapot},
		{path: "/callback/google", wantStatus: http.StatusNotFound},
		{path: "/auth/unknown", wantStatus: http.StatusNotFound},
		{path: "/logout", wantStatus: http.StatusTeapot},
		{path: "/logout/callback", wantStatus: http.StatusTeapot},
		{path: "/approval", wantStatus: http.StatusTeapot},
		{path: "/theme/styles.css", wantStatus: http.StatusTeapot},
		{path: "/static/browser-flow.js", wantStatus: http.StatusTeapot},
		{path: "/auth/login", wantStatus: http.StatusAccepted},
		{path: "/auth/callback", wantStatus: http.StatusCreated},
	} {
		t.Run(test.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.path, nil))
			if recorder.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, test.wantStatus)
			}
		})
	}
	for _, test := range []struct {
		path, origin string
		want         int
	}{
		{"/auth/local/login", origin, http.StatusTeapot},
		{"/auth/ldap/login", "https://other.example.test", http.StatusForbidden},
		{"/logout", "", http.StatusForbidden},
		{"/approval", "", http.StatusForbidden},
		{"/token", "", http.StatusTeapot},
		{"/token/introspect", "", http.StatusTeapot},
		{"/userinfo", "", http.StatusTeapot},
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, test.path, nil)
		request.Header.Set("Origin", test.origin)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code != test.want {
			t.Errorf("POST %s = %d, want %d", test.path, recorder.Code, test.want)
		}
	}
}

func TestIdentityMutationsRequireCSRF(t *testing.T) {
	const origin = "https://app.example.test"
	_, sessions := newSecurityTestBrowser(t, origin)
	server := newHTTPServer(&config.Config{PublicURL: origin}, t.Context(), httpDependencies{Sessions: sessions})
	userID, environmentID := uuid.NewString(), uuid.NewString()
	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users", `{"email":"user@example.test","display_name":"User","identity_provider":"local","password":"` + uuid.NewString() + `"}`},
		{http.MethodPatch, "/api/v1/users/" + userID, `{"display_name":"Updated"}`},
		{http.MethodPost, "/api/v1/users/" + userID + "/password", `{"password":"` + uuid.NewString() + `"}`},
		{http.MethodPost, "/api/v1/users/" + userID + "/disable", ""},
		{http.MethodPost, "/api/v1/users/" + userID + "/enable", ""},
		{http.MethodDelete, "/api/v1/users/" + userID, ""},
		{http.MethodPost, "/api/v1/environments", `{"name":"Acme"}`},
		{http.MethodPatch, "/api/v1/environments/" + environmentID, `{"name":"Updated"}`},
		{http.MethodDelete, "/api/v1/environments/" + environmentID, ""},
	}
	for _, test := range cases {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), test.method, origin+test.path, strings.NewReader(test.body))
			request.Header.Set("Origin", origin)
			if test.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")
		})
	}
}

func TestBrowserMutationRevalidatesSessionUnderLock(t *testing.T) {
	const origin = "https://app.example.test"
	for _, test := range []struct {
		name      string
		nativeErr error
		status    int
		code      string
	}{
		{"active", nil, http.StatusCreated, ""},
		{"revoked", session.ErrSessionExpired, http.StatusUnauthorized, "authentication_required"},
		{"unavailable", session.ErrOIDCProvider, http.StatusServiceUnavailable, "authentication_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			browser, sessions := newSecurityTestBrowser(t, origin)
			locked, checks := false, 0
			actor := authz.User(browser.user.ID)
			browser.onLock = func(ctx context.Context) {
				if allowsBrowserPrincipal(ctx, actor) {
					t.Fatal("browser mutation admitted before revalidation")
				}
				locked = true
			}
			browser.onSession = func(activity bool) error {
				if activity {
					t.Fatal("mutation extended the idle deadline")
				}
				checks++
				if locked {
					return test.nativeErr
				}
				return nil
			}
			var admitted context.Context
			store := auditGroupStore{onCreate: func(scope context.Context) {
				if !locked || !allowsBrowserPrincipal(scope, actor) || allowsBrowserPrincipal(scope, authz.User(uuid.New())) {
					t.Fatal("mutation must admit only the verified browser user")
				}
				admitted = scope
			}}
			checker := newAuditAuthorizer(t, true)
			groups, err := group.NewService(store, store, checker, browserMutationLocker{locker: browser, sessions: sessions})
			if err != nil {
				t.Fatal(err)
			}
			server := newHTTPServer(&config.Config{PublicURL: origin}, t.Context(), httpDependencies{Sessions: sessions, Groups: groups})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/groups", strings.NewReader(`{"name":"Release managers"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret))
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if test.code != "" {
				assertProblem(t, response, test.status, test.code)
			} else if response.Code != test.status {
				t.Fatalf("mutation status = %d, want %d", response.Code, test.status)
			}
			if checks != 2 || (admitted != nil) != (test.nativeErr == nil) {
				t.Fatalf("session checks = %d, write = %t", checks, admitted != nil)
			}
			if admitted != nil && allowsBrowserPrincipal(context.WithoutCancel(admitted), actor) {
				t.Fatal("browser admission outlived the mutation")
			}
		})
	}
}

func TestOpenAPIAcceptsEncodedProviderZoneIdentifier(t *testing.T) {
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	path := "/api/v1/environments/" + uuid.NewString() + "/servers/" + uuid.NewString() + "/zones/opaque%2Fzone%3Fone%23two"
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("encoded zone route status = %d, want 401", response.Code)
	}
}

func TestOpenAPIValidationRejectsRequestsOutsideTheContract(t *testing.T) {
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	environmentPath := "/api/v1/environments/" + uuid.NewString()
	zonePath := environmentPath + "/servers/" + uuid.NewString() + "/zones/example.test."
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "limit below minimum", method: http.MethodGet, path: "/api/v1/users?limit=0"},
		{name: "unknown create field", method: http.MethodPost, path: "/api/v1/users", body: `{"email":"user@example.test","display_name":"User","identity_provider":"oidc","unexpected":true}`},
		{name: "empty profile patch", method: http.MethodPatch, path: "/api/v1/users/" + uuid.New().String(), body: `{}`},
		{name: "immutable login email", method: http.MethodPatch, path: "/api/v1/users/" + uuid.NewString(), body: `{"display_name":"User","email":"different@example.test"}`},
		{name: "missing environment name", method: http.MethodPatch, path: environmentPath, body: `{}`},
		{name: "null environment name", method: http.MethodPatch, path: environmentPath, body: `{"name":null}`},
		{name: "nul environment name", method: http.MethodPost, path: "/api/v1/environments", body: `{"name":"a\u0000b"}`},
		{name: "nul user display name", method: http.MethodPost, path: "/api/v1/users", body: `{"email":"user@example.test","display_name":"a\u0000b","identity_provider":"oidc"}`},
		{name: "nul group name", method: http.MethodPost, path: "/api/v1/groups", body: `{"name":"a\u0000b"}`},
		{name: "nul group description", method: http.MethodPost, path: "/api/v1/groups", body: `{"name":"Group","description":"a\u0000b"}`},
		{name: "nul service account name", method: http.MethodPost, path: "/api/v1/service-accounts", body: `{"name":"a\u0000b"}`},
		{name: "nul service account description", method: http.MethodPost, path: "/api/v1/service-accounts", body: `{"name":"Account","description":"a\u0000b"}`},
		{name: "nul personal token name", method: http.MethodPost, path: "/api/v1/users/me/tokens", body: `{"name":"a\u0000b","grants":[]}`},
		{name: "nul service account token name", method: http.MethodPost, path: "/api/v1/service-accounts/" + uuid.NewString() + "/tokens", body: `{"name":"a\u0000b"}`},
		{name: "nul environment search", method: http.MethodGet, path: "/api/v1/environments?search=a%00b"},
		{name: "nul user search", method: http.MethodGet, path: "/api/v1/users?search=a%00b"},
		{name: "nul group search", method: http.MethodGet, path: "/api/v1/groups?search=a%00b"},
		{name: "nul service account search", method: http.MethodGet, path: "/api/v1/service-accounts?search=a%00b"},
		{name: "nul grantable identity search", method: http.MethodGet, path: environmentPath + "/grantable-identities?search=a%00b"},
		{name: "missing zone kind", method: http.MethodPatch, path: zonePath, body: `{}`},
		{name: "old flat zone setting", method: http.MethodPost, path: zonePath[:strings.LastIndex(zonePath, "/")], body: `{"name":"example.test","kind":"native","nameservers":["ns.example.test."]}`},
		{name: "null zone kind", method: http.MethodPatch, path: zonePath, body: `{"kind":null}`},
		{name: "empty zone kind", method: http.MethodPatch, path: zonePath, body: `{"kind":""}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), test.method, test.path, strings.NewReader(test.body))
			if test.method == http.MethodPatch && test.path == zonePath {
				request.Header.Set("Izena-Expected-Version", testZoneContext)
			}
			if test.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, http.StatusBadRequest, "invalid_request")
		})
	}
}

func TestRejectedAPIRequestKeepsItsRouteTemplate(t *testing.T) {
	handler := openAPIValidationMiddlewareWithSpec(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler was called for an invalid request")
	}), loadOpenAPIContract())
	state, ctx := observability.EnsureRequestState(t.Context())
	request := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/api/v1/users/"+uuid.NewString(), strings.NewReader(`{"display_name":"User","unexpected":true}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest || state.Route() != "/api/v1/users/{user_id}" {
		t.Fatalf("status = %d with route %q, want 400 with the OpenAPI route template", recorder.Code, state.Route())
	}
}

func TestInvalidRequestsReturnCorrelatedProblems(t *testing.T) {
	server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{MaxRequestBodyBytes: 32}}, t.Context(), httpDependencies{})
	for _, test := range []struct {
		method, path, body string
		want               int
	}{
		// A repeated scalar fails binding before the strict handler runs.
		{http.MethodGet, "/api/v1/users?limit=1&limit=2", "", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/groups", "{", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/users/me/password", "{", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/groups", `{"name":"a group name longer than the configured body limit"}`, http.StatusRequestEntityTooLarge},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), test.method, test.path, strings.NewReader(test.body))
		if test.body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		server.Handler.ServeHTTP(w, r)
		assertProblem(t, w, test.want, "invalid_request")
	}
}

func TestUnknownAPIRouteDoesNotFallThroughToBrowserHandler(t *testing.T) {
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	for _, test := range []struct{ path, code string }{
		{"/api", "not_found"},
		{"/api/v2/users", "not_found"},
		{"/api/v1/not-a-route", "invalid_request"},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.path, nil)
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, http.StatusNotFound, test.code)
		})
	}
}

func TestEmbeddedContractMatchesAPIPrefix(t *testing.T) {
	spec := loadOpenAPIContract()
	if err := spec.Validate(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := openAPIValidationMiddlewareWithSpec(next, spec)
	for _, tc := range []struct {
		method, path string
		want         int
		route        string
	}{
		{"GET", "/health/ready", http.StatusNoContent, ""},
		{"GET", "/api/v1/session", http.StatusNoContent, "/api/v1/session"},
		{"GET", "/api/v1/unknown", http.StatusNotFound, ""},
		{"GET", "/api/v1/users?limit=invalid", http.StatusBadRequest, "/api/v1/users"},
		{"POST", "/api/v1/session", http.StatusNotFound, ""},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			state, ctx := observability.EnsureRequestState(t.Context())
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, tc.method, tc.path, nil))
			if recorder.Code != tc.want || state.Route() != tc.route {
				t.Errorf("status and route = %d, %q, want %d, %q", recorder.Code, state.Route(), tc.want, tc.route)
			}
		})
	}
}

func TestRequestLogScopeUsesMatchedResourceParameters(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(observability.NewContextHandler(slog.NewJSONHandler(&output, nil))))
	t.Cleanup(func() { slog.SetDefault(previous) })
	server := newHTTPServer(&config.Config{PublicURL: "https://app.example.test"}, t.Context(), httpDependencies{})
	const environmentID = "11111111-1111-4111-8111-111111111111"
	const serverID = "22222222-2222-4222-8222-222222222222"
	for _, test := range []struct{ path, environment, server string }{
		{"/api/v1/environments/" + environmentID + "/servers/" + serverID, environmentID, serverID},
		{"/api/v1/environments/not-an-id/servers/also-not-an-id", "", ""},
		{"/auth/unmatched/environments/" + environmentID + "/servers/" + serverID, "", ""},
	} {
		output.Reset()
		server.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.path, nil))
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]string{"environment_id": test.environment, "server_id": test.server} {
			if got, _ := record[key].(string); got != want {
				t.Errorf("%s on %s = %q, want %q", key, test.path, got, want)
			}
		}
	}
}
