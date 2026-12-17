package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type securityTestBearer struct {
	principal authz.Principal
	err       error
}

func (a securityTestBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	return request.Context(), a.principal, a.err
}

type securityTestSessions struct {
	record db.SessionRecord
	user   db.UserRecord
}

const (
	securityNativeProof = "native-session-proof"
	securityBrowserFlow = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func (*securityTestSessions) CreateLoginState(context.Context, db.LoginStateRecord) error {
	return nil
}

func (*securityTestSessions) ConsumeLoginState(context.Context, []byte, []byte, time.Time) (string, error) {
	return "", db.ErrLoginStateNotFound
}

func (s *securityTestSessions) CreateSession(_ context.Context, value db.SessionRecord) error {
	s.record = value
	return nil
}

func (s *securityTestSessions) LogoutBrowserFlow(_ context.Context, flowHash []byte) error {
	if !bytes.Equal(flowHash, s.record.BrowserFlowHash) {
		return nil
	}
	s.record = db.SessionRecord{}
	return nil
}

func (s *securityTestSessions) SessionBinding(_ context.Context, id string, flowHash []byte) (db.SessionBinding, db.UserRecord, error) {
	if s.record.DexSessionID == "" || id != s.record.DexSessionID && (flowHash == nil || !bytes.Equal(flowHash, s.record.BrowserFlowHash)) {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{CSRFSecret: s.record.CSRFSecret, DexSessionID: s.record.DexSessionID, BrowserFlowHash: s.record.BrowserFlowHash}, s.user, nil
}

func (s *securityTestSessions) ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error) {
	return s.user, nil
}

type securityTestOIDC struct {
	revoke   func(string) error
	sessions map[string]string
}

func (securityTestOIDC) AuthorizationURL(_ context.Context, state, _, _ string) (string, error) {
	return "https://dex.example.test/auth?state=" + url.QueryEscape(state), nil
}

func (securityTestOIDC) Exchange(context.Context, string, string, string) (session.OIDCLogin, error) {
	return session.OIDCLogin{}, errors.New("not used")
}

func (s securityTestOIDC) CurrentSession(_ context.Context, proof string, bind func(string) (bool, error)) (session.AuthoritySession, error) {
	id := s.sessions[proof]
	if proof == securityNativeProof {
		id = "test-native-session"
	}
	if id == "" {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	if bind != nil {
		if _, err := bind(id); err != nil {
			return session.AuthoritySession{}, err
		}
	}
	return session.AuthoritySession{ID: id, IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(2 * time.Hour)}, nil
}
func (s securityTestOIDC) RevokeBrowserSession(_ context.Context, id string) error {
	if s.revoke != nil {
		return s.revoke(id)
	}
	return nil
}

func newSecurityTestSession(t *testing.T) (*session.Service, db.UserRecord) {
	return newSecurityTestSessionWithPasswordGate(t, true)
}

func newSecurityTestSessionWithPasswordGate(t *testing.T, passwordChangeRequired bool) (*session.Service, db.UserRecord) {
	return newSecurityTestSessionWithAuthority(t, passwordChangeRequired, securityTestOIDC{})
}

func newSecurityTestSessionWithAuthority(t *testing.T, passwordChangeRequired bool, authority session.BrowserAuthority) (*session.Service, db.UserRecord) {
	t.Helper()
	user := db.UserRecord{ID: uuid.New(), Email: "admin@example.test", DisplayName: "Admin", Status: "active", MustChangePassword: passwordChangeRequired}
	flowHash := sha256.Sum256(make([]byte, 32))
	now := time.Now().UTC()
	sessions := &securityTestSessions{user: user, record: db.SessionRecord{
		DexSessionID: "test-native-session", UserID: user.ID, CSRFSecret: []byte(strings.Repeat("c", 32)),
		ExpiresAt: now.Add(2 * time.Hour), BrowserFlowHash: flowHash[:],
	}}
	service, err := session.NewService(sessions, sessions, authority, session.Config{
		AdmissionLocker: securityTestLocker{}, LoginStateTimeout: 5 * time.Minute, CookieName: "izena_session",
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, user
}

func securitySessionCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func TestLoginHandlerUsesBrowserFlowCookie(t *testing.T) {
	sessions, _ := newSecurityTestSession(t)
	for _, test := range []struct {
		publicURL    string
		wantSecure   bool
		cookiePrefix string
	}{
		{publicURL: "https://izena.example.test", wantSecure: true, cookiePrefix: "__Host-"},
		{publicURL: "http://localhost:8080"},
	} {
		t.Run(test.publicURL, func(t *testing.T) {
			cfg := &config.Config{PublicURL: test.publicURL}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.publicURL+"/auth/login?return_to=%2F", nil)
			flowCookie := initializeSecurityBrowserFlow(t, cfg)
			request.AddCookie(flowCookie)
			request.Header.Set("Forwarded", "proto=https;host=attacker.example.test")
			request.Header.Set("X-Forwarded-Host", "attacker.example.test")
			request.Header.Set("X-Forwarded-Proto", "https")
			recorder := httptest.NewRecorder()

			loginHandler(cfg, sessions, nil).ServeHTTP(recorder, request)

			location, err := url.Parse(recorder.Header().Get("Location"))
			if recorder.Code != http.StatusFound || err != nil || location.Query().Get("state") == "" {
				t.Fatal("login did not start a bound authorization request")
			}
			if len(recorder.Result().Cookies()) != 0 {
				t.Fatal("login issued a cookie in addition to the browser flow cookie")
			}
			if flowCookie.Value == "" || !flowCookie.HttpOnly || flowCookie.Secure != test.wantSecure || flowCookie.SameSite != http.SameSiteLaxMode || flowCookie.Path != "/" || flowCookie.Domain != "" || strings.HasPrefix(flowCookie.Name, "__Host-") != test.wantSecure {
				t.Fatal("browser flow cookie has invalid security attributes")
			}
			if session.BrowserCookieName(cfg.PublicURL) != test.cookiePrefix+"izena_session" {
				t.Fatal("session cookie name does not match the public origin")
			}
		})
	}
}

func TestPasswordChangeGateAndCSRFUseProblemDetails(t *testing.T) {
	sessions, _ := newSecurityTestSession(t)
	const publicURL = "https://izena.example.test"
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

	for _, test := range []struct{ operation, path string }{
		{"ListEnvironments", "/api/v1/environments"}, {"ListUsers", "/api/v1/users"},
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.path, nil)
		request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
		assertProblem(t, serve(test.operation, request), http.StatusForbidden, "password_change_required")
	}

	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/session", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	assertProblem(t, serve("ListEnvironments", request), http.StatusUnauthorized, "authentication_required")
	recorder := serve("GetSession", request)
	if recorder.Code != http.StatusOK || called != 1 {
		t.Fatalf("session status = %d, handler calls = %d, want allowed session read", recorder.Code, called)
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	recorder = serve("ChangeMyPassword", request)
	assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", "https://evil.example.test")
	request.Header.Set("X-Forwarded-Host", "izena.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	recorder = serve("ChangeMyPassword", request)
	assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")
	if called != 1 {
		t.Fatal("CSRF rejection reached the password handler")
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", publicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	recorder = serve("ChangeMyPassword", request)
	if recorder.Code != http.StatusOK || called != 2 {
		t.Fatalf("password change status = %d, handler calls = %d, want allowed mutation", recorder.Code, called)
	}
}

func TestSessionActivityRequiresBoundNativeSessionAndCSRF(t *testing.T) {
	checks, activityCalls := 0, 0
	var activityErr error
	sessions, _ := newSecurityTestSessionWithAuthority(t, true, mutationSessionAuthority{current: func(activity bool) error {
		checks++
		if activity {
			activityCalls++
			return activityErr
		}
		return nil
	}})
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	server := newHTTPServer(cfg, context.Background(), httpDependencies{Sessions: sessions})
	for _, test := range []struct {
		name   string
		native bool
		csrf   bool
		origin string
		status int
		err    error
	}{
		{name: "missing native proof", csrf: true, origin: cfg.PublicURL, status: http.StatusUnauthorized},
		{name: "missing csrf", native: true, origin: cfg.PublicURL, status: http.StatusForbidden},
		{name: "cross origin", native: true, csrf: true, origin: "https://other.example.test", status: http.StatusForbidden},
		{name: "valid during required password change", native: true, csrf: true, origin: cfg.PublicURL, status: http.StatusOK},
		{name: "activity storage unavailable", native: true, csrf: true, origin: cfg.PublicURL, status: http.StatusServiceUnavailable, err: session.ErrActivityUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			checks, activityCalls = 0, 0
			activityErr = test.err
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/session/activity", nil)
			request.Header.Set("Origin", test.origin)
			if test.native {
				request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			}
			if test.csrf {
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
			}
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("activity status = %d, want %d", recorder.Code, test.status)
			}
			if test.err != nil {
				assertProblem(t, recorder, test.status, "authentication_unavailable")
			}
			if activityCalls > 1 || (activityCalls == 1) != (test.status == http.StatusOK || test.err != nil) {
				t.Fatalf("activity updates = %d for status %d", activityCalls, test.status)
			}
			if test.native && checks != 1 || !test.native && checks != 0 {
				t.Fatalf("Dex session checks = %d for status %d", checks, test.status)
			}
		})
	}
}

func TestLogoutRejectsCrossOriginCookieMutation(t *testing.T) {
	sessions, _ := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/logout", nil)
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", "https://evil.example.test")
	request.Header.Set("Forwarded", "proto=https;host=izena.example.test")
	request.Header.Set("X-Forwarded-Host", "izena.example.test")
	request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
	recorder := httptest.NewRecorder()

	logoutHandler(cfg, sessions).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("logout status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

func TestHTTPServerAppliesBrowserSecurityHeadersToSPAAPIAndAuth(t *testing.T) {
	sessions, _ := newSecurityTestSession(t)
	cfg := &config.Config{PublicURL: "https://izena.example.test", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	server := newHTTPServer(cfg, context.Background(), httpDependencies{Sessions: sessions})

	for _, test := range []struct {
		name  string
		path  string
		cache string
	}{
		{name: "SPA", path: "/"},
		{name: "password change", path: "/session/password-change"},
		{name: "session ended", path: "/session/ended"},
		{name: "API", path: "/api/v1/system/version", cache: "no-store"},
		{name: "authentication", path: "/auth/login?return_to=%2F", cache: "no-store"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, nil)
			request.Header.Set("Origin", "https://evil.example.test")
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)

			if policy := recorder.Header().Get("Content-Security-Policy"); policy == "" || strings.Contains(policy, "*") || strings.Contains(policy, "'unsafe-inline'") {
				t.Fatalf("content security policy = %q, want explicit sources", policy)
			}
			for header, want := range map[string]string{
				"Cross-Origin-Opener-Policy":   "same-origin",
				"Cross-Origin-Resource-Policy": "same-origin",
				"Referrer-Policy":              "strict-origin-when-cross-origin",
				"X-Content-Type-Options":       "nosniff",
				"X-Frame-Options":              "DENY",
				"Strict-Transport-Security":    "max-age=63072000",
			} {
				if got := recorder.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("unexpected CORS allowance %q", got)
			}
			if test.cache != "" && recorder.Header().Get("Cache-Control") != test.cache {
				t.Fatalf("Cache-Control = %q, want %q", recorder.Header().Get("Cache-Control"), test.cache)
			}
		})
	}
}

func TestHTTPServerDoesNotStoreSessionOrAuthenticationResponses(t *testing.T) {
	sessions, _ := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	server := newHTTPServer(cfg, context.Background(), httpDependencies{Sessions: sessions, Users: newSessionTestUsers(t, securityTestLocker{})})

	for _, test := range []struct {
		name    string
		method  string
		path    string
		prepare func(*http.Request)
	}{
		{
			name:   "session",
			method: http.MethodGet,
			path:   "/api/v1/session",
			prepare: func(request *http.Request) {
				request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			},
		},
		{name: "login", method: http.MethodGet, path: "/auth/login?return_to=%2F"},
		{name: "callback failure", method: http.MethodGet, path: "/auth/callback"},
		{
			name:   "logout",
			method: http.MethodPost,
			path:   "/auth/logout",
			prepare: func(request *http.Request) {
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
				request.Header.Set("Origin", cfg.PublicURL)
				request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(context.Background(), test.method, test.path, nil)
			if test.prepare != nil {
				test.prepare(request)
			}
			recorder := httptest.NewRecorder()

			server.Handler.ServeHTTP(recorder, request)

			if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

func TestMountDexRoutesKeepsApplicationAuthRoutesExact(t *testing.T) {
	router := chi.NewRouter()
	mountDexRoutes(router, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	}))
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
		{path: "/callback/google", wantStatus: http.StatusTeapot},
		{path: "/theme/styles.css", wantStatus: http.StatusTeapot},
		{path: "/static/browser-flow.js", wantStatus: http.StatusTeapot},
		{path: "/auth/login", wantStatus: http.StatusAccepted},
		{path: "/auth/callback", wantStatus: http.StatusCreated},
	} {
		t.Run(test.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, nil))
			if recorder.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, test.wantStatus)
			}
		})
	}
}

func TestMalformedPasswordRequestReturnsProblemDetails(t *testing.T) {
	server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{MaxRequestBodyBytes: 1024}}, context.Background(), httpDependencies{})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusBadRequest, "invalid_request")
}

func TestIdentityAndEnvironmentMutationsRequireCSRF(t *testing.T) {
	sessions, _ := newSecurityTestSessionWithPasswordGate(t, false)
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions})
	userID, environmentID := uuid.NewString(), uuid.NewString()
	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users", `{"email":"user@example.test","display_name":"User","identity_provider":"local","password":"correct horse battery staple"}`},
		{http.MethodPatch, "/api/v1/users/" + userID, `{"display_name":"Updated"}`},
		{http.MethodPost, "/api/v1/users/" + userID + "/password", `{"password":"correct horse battery staple"}`},
		{http.MethodPost, "/api/v1/users/" + userID + "/disable", ""},
		{http.MethodPost, "/api/v1/users/" + userID + "/enable", ""},
		{http.MethodDelete, "/api/v1/users/" + userID, ""},
		{http.MethodPost, "/api/v1/environments", `{"name":"Acme"}`},
		{http.MethodPatch, "/api/v1/environments/" + environmentID, `{"name":"Updated"}`},
		{http.MethodDelete, "/api/v1/environments/" + environmentID, ""},
	}
	for _, test := range cases {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), test.method, test.path, strings.NewReader(test.body))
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
	for _, test := range []struct {
		name      string
		nativeErr error
		status    int
		code      string
	}{
		{name: "active", status: http.StatusCreated},
		{name: "revoked", nativeErr: session.ErrSessionExpired, status: http.StatusUnauthorized, code: "authentication_required"},
		{name: "unavailable", nativeErr: session.ErrOIDCProvider, status: http.StatusServiceUnavailable, code: "authentication_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			locked := false
			checks := 0
			authority := mutationSessionAuthority{
				current: func(activity bool) error {
					if activity {
						t.Fatal("session validation extended the idle deadline")
					}
					checks++
					if locked {
						return test.nativeErr
					}
					return nil
				},
			}
			sessions, _ := newSecurityTestSessionWithAuthority(t, false, authority)
			envs := &securityTestEnvironmentMutation{locker: browserMutationLocker{
				locker: securityTestLocker{afterAcquire: func() { locked = true }}, sessions: sessions,
			}}
			server := newHTTPServer(&config.Config{PublicURL: "https://izena.example.test"}, t.Context(), httpDependencies{
				Sessions: sessions, Environments: envs,
			})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://izena.example.test/api/v1/environments", strings.NewReader(`{"name":"Acme"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://izena.example.test")
			request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'c'}, 32)))
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if test.code != "" {
				assertProblem(t, response, test.status, test.code)
			} else if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, test.status, response.Body)
			}
			if checks != 2 || envs.wrote != (test.nativeErr == nil) || envs.wrote && !envs.revalidated {
				t.Fatalf("session checks = %d, write = %t", checks, envs.wrote)
			}
			if envs.scope != nil {
				if allowsBrowserPrincipal(context.WithoutCancel(envs.scope), authz.User(envs.actorID)) {
					t.Fatal("browser admission outlived the mutation")
				}
			}
		})
	}
}

type mutationSessionAuthority struct {
	securityTestOIDC
	current func(activity bool) error
}

func (a mutationSessionAuthority) CurrentSession(ctx context.Context, proof string, bind func(string) (bool, error)) (session.AuthoritySession, error) {
	return a.securityTestOIDC.CurrentSession(ctx, proof, func(id string) (bool, error) {
		activity, err := bind(id)
		if err != nil {
			return false, err
		}
		return activity, a.current(activity)
	})
}

type securityTestEnvironmentMutation struct {
	environmentService
	locker      locking.Locker
	wrote       bool
	revalidated bool
	scope       context.Context
	actorID     uuid.UUID
}

func (e *securityTestEnvironmentMutation) Create(ctx context.Context, actor authz.Principal, name string) (environment.Environment, error) {
	e.actorID = actor.ID
	initial := allowsBrowserPrincipal(ctx, actor)
	err := e.locker.Lock(ctx, func(lockContext context.Context) error {
		e.wrote = true
		verified := allowsBrowserPrincipal(lockContext, actor)
		wrongUser := allowsBrowserPrincipal(lockContext, authz.User(uuid.New()))
		e.revalidated = !initial && verified && !wrongUser
		e.scope = lockContext
		return nil
	})
	return environment.Environment{ID: uuid.New(), Name: name}, err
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
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{})
	environmentPath := "/api/v1/environments/" + uuid.NewString()
	zonePath := environmentPath + "/servers/" + uuid.NewString() + "/zones/example.test."
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "limit below minimum", method: http.MethodGet, path: "/api/v1/users?limit=0"},
		{name: "unknown create field", method: http.MethodPost, path: "/api/v1/users", body: `{"email":"user@example.test","display_name":"User","password":"correct horse battery staple","unexpected":true}`},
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
			request := httptest.NewRequestWithContext(context.Background(), test.method, test.path, strings.NewReader(test.body))
			if test.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, http.StatusBadRequest, "invalid_request")
		})
	}
}

func TestMalformedAPIRequestNeverReachesHandler(t *testing.T) {
	called := false
	handler := openAPIValidationMiddlewareWithSpec(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}), loadOpenAPIContract())
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users", strings.NewReader(`{"email":"user@example.test","display_name":"User","password":"valid password","unexpected":true}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if called {
		t.Fatal("handler was called for an invalid request")
	}
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
}

func TestRejectedAPIRequestKeepsItsRouteTemplate(t *testing.T) {
	handler := openAPIValidationMiddlewareWithSpec(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler was called for an invalid request")
	}), loadOpenAPIContract())
	state, ctx := observability.EnsureRequestState(context.Background())
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/users", strings.NewReader(`{"unexpected":true}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest || state.Route() != "/api/v1/users" {
		t.Fatalf("status = %d with route %q, want 400 with the OpenAPI route template", recorder.Code, state.Route())
	}
}

func TestOpenAPIValidationHonorsMaxRequestBodyBytes(t *testing.T) {
	server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{MaxRequestBodyBytes: 32}}, context.Background(), httpDependencies{})
	body := `{"email":"user@example.test","display_name":"` + strings.Repeat("x", 128) + `","identity_provider":"local","password":"correct horse battery staple"}`
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusBadRequest, "invalid_request")
}

func TestUnknownAPIRouteDoesNotFallThroughToBrowserHandler(t *testing.T) {
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/not-a-route", nil)
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusNotFound, "invalid_request")
}

func TestAuthorizationHeaderDoesNotFallBackToCookieSession(t *testing.T) {
	sessions, _ := newSecurityTestSessionWithPasswordGate(t, false)
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Sessions: sessions})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/session", nil)
	request.Header.Set("Authorization", "Bearer malformed")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusUnauthorized, "authentication_required")
}

func TestAuthenticationPolicyRejectsBearerOnBrowserOnlyOperation(t *testing.T) {
	called := false
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		called = true
		return nil, nil
	}
	handler := strictSessionMiddleware(nil, "https://izena.example.test", securityTestBearer{principal: authz.ServiceAccount(uuid.New())}, nil)(next, "ChangeMyPassword")
	request := matchedTestRequest(t, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/users/me/password", nil))
	request.Header.Set("Authorization", "Bearer test")
	_, err := handler(request.Context(), httptest.NewRecorder(), request, nil)
	if !errors.Is(err, httpserver.ErrAuthenticationRequired) {
		t.Fatalf("middleware error = %v, want authentication required", err)
	}
	if called {
		t.Fatal("handler was called for a disallowed credential mode")
	}
}

func TestAuthenticationPolicyRequiresPrincipalBeforeProtectedHandler(t *testing.T) {
	for _, failure := range []string{"missing credential", "missing security requirements", "empty principal"} {
		t.Run(failure, func(t *testing.T) {
			next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
				t.Fatal("protected handler was called without an authenticated principal")
				return nil, nil
			}
			handler := strictSessionMiddleware(nil, "https://izena.example.test", securityTestBearer{}, nil)(next, "ListEnvironments")
			request := matchedTestRequest(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments", nil))
			switch failure {
			case "missing security requirements":
				route := *request.Context().Value(validatedRouteKey{}).(*routers.Route)
				operation := *route.Operation
				operation.Security = &openapi3.SecurityRequirements{}
				route.Operation = &operation
				request = request.WithContext(context.WithValue(request.Context(), validatedRouteKey{}, &route))
			case "empty principal":
				request.Header.Set("Authorization", "Bearer test")
			}
			if _, err := handler(request.Context(), httptest.NewRecorder(), request, nil); !errors.Is(err, httpserver.ErrAuthenticationRequired) {
				t.Fatalf("middleware error = %v, want authentication required", err)
			}
		})
	}
}

func TestBearerAuthenticationFailuresUseDocumentedHTTPStatuses(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "invalid credential", err: serviceaccount.ErrBearerAuthentication, status: http.StatusUnauthorized, code: "authentication_required"},
		{name: "dependency unavailable", err: serviceaccount.ErrBearerUnavailable, status: http.StatusServiceUnavailable, code: "dependency_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Bearer: securityTestBearer{err: test.err}})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments", nil)
			request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, test.status, test.code)
		})
	}
}

func TestAuthenticationPolicyAllowsBearerWithoutCSRFOnZoneMutation(t *testing.T) {
	var got authz.Principal
	next := func(ctx context.Context, _ http.ResponseWriter, _ *http.Request, _ any) (any, error) {
		got, _ = requestPrincipal(ctx)
		if _, ok := session.BrowserSessionFromContext(ctx); ok {
			t.Fatal("bearer request received browser session state")
		}
		return nil, nil
	}
	actor := authz.ServiceAccount(uuid.New())
	handler := strictSessionMiddleware(nil, "https://izena.example.test", securityTestBearer{principal: actor}, nil)(next, "CreateZone")
	request := matchedTestRequest(t, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/environments/environment/servers/server/zones", nil))
	request.Header.Set("Authorization", "Bearer test")
	if _, err := handler(request.Context(), httptest.NewRecorder(), request, nil); err != nil {
		t.Fatalf("middleware error = %v, want nil", err)
	}
	if got != actor {
		t.Fatalf("principal = %+v, want bearer service account", got)
	}
}

func assertProblem(t *testing.T, recorder *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d; body = %s", recorder.Code, status, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("content type = %q, want application/problem+json", got)
	}
	var value map[string]any
	if err := json.NewDecoder(recorder.Body).Decode(&value); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if value["code"] != code {
		t.Fatalf("problem code = %v, want %q", value["code"], code)
	}
	if requestID, ok := value["request_id"].(string); !ok || requestID == "" || requestID != recorder.Header().Get("X-Request-ID") {
		t.Fatalf("request_id = %v, want response X-Request-ID", value["request_id"])
	}
}

type securityTestLocker struct{ afterAcquire func() }

func (l securityTestLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	if l.afterAcquire != nil {
		l.afterAcquire()
	}
	return fn(ctx)
}

func TestLoginCanonicalizesBeforeCreatingBrowserBindings(t *testing.T) {
	sessions, _ := newSecurityTestSession(t)
	cfg := &config.Config{PublicURL: "http://127.0.0.1:5473", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:5473/auth/login?return_to=%2Fdns%3Fzone%3Dexample", nil)
	request.Header.Set("X-Forwarded-Host", "attacker.example.test")
	response := httptest.NewRecorder()
	login := loginHandler(cfg, sessions, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	login.ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "http://127.0.0.1:5473/auth/login?return_to=%2Fdns%3Fzone%3Dexample" {
		t.Fatalf("canonical login redirect: %d %q", response.Code, response.Header().Get("Location"))
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatal("alias received login binding cookies")
	}
	canonical := httptest.NewRequestWithContext(t.Context(), http.MethodGet, response.Header().Get("Location"), nil)
	result := httptest.NewRecorder()
	login.ServeHTTP(result, canonical)
	if result.Code != http.StatusOK || len(result.Result().Cookies()) != 0 {
		t.Fatal("canonical cold login did not wait for browser initialization")
	}
	canonical.AddCookie(initializeSecurityBrowserFlow(t, cfg))
	result = httptest.NewRecorder()
	login.ServeHTTP(result, canonical)
	location, err := url.Parse(result.Header().Get("Location"))
	if result.Code != http.StatusFound || err != nil || location.Query().Get("state") == "" {
		t.Fatal("initialized canonical login did not start authorization")
	}
}

func TestRequestLogScopeUsesMatchedResourceParameters(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(observability.NewContextHandler(slog.NewJSONHandler(&output, nil))))
	t.Cleanup(func() { slog.SetDefault(previous) })
	server := newHTTPServer(&config.Config{PublicURL: "https://izena.example.test"}, t.Context(), httpDependencies{})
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

func (l securityTestLocker) LockDNSAdmission(ctx context.Context, check func(context.Context) error) error {
	return l.Lock(ctx, check)
}
