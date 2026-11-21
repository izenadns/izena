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

	"github.com/izenadns/izena/internal/auth/claims"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type securityTestBearer struct {
	principal authz.Principal
	err       error
}

func (a securityTestBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	return request.Context(), a.principal, a.err
}

type securityTestStates struct{}

func (securityTestStates) EnsureBrowserFlow(context.Context, []byte, time.Time) (int64, error) {
	return 0, nil
}

func (securityTestStates) CreateLoginState(context.Context, db.LoginStateRecord) error {
	return nil
}

func (securityTestStates) ConsumeLoginState(context.Context, []byte, []byte, []byte, time.Time) (db.PendingLogin, error) {
	return db.PendingLogin{}, db.ErrLoginStateNotFound
}

type securityTestSessions struct {
	record db.SessionRecord
	user   db.UserRecord
}

func (s *securityTestSessions) CreateSessionForBrowserFlow(_ context.Context, value db.SessionRecord, _ int64) error {
	s.record = value
	return nil
}

func (s *securityTestSessions) LogoutBrowserFlow(_ context.Context, flowHash []byte, _ time.Time) error {
	if !bytes.Equal(flowHash, s.record.BrowserFlowHash) || len(s.record.TokenHash) == 0 {
		return nil
	}
	s.record = db.SessionRecord{}
	return nil
}

func (s *securityTestSessions) SessionByTokenHash(_ context.Context, hash []byte) (db.SessionBinding, db.UserRecord, error) {
	if !bytes.Equal(hash, s.record.TokenHash) || len(s.record.TokenHash) == 0 {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{CSRFSecret: s.record.CSRFSecret, DexSessionID: s.record.DexSessionID, BrowserFlowHash: s.record.BrowserFlowHash}, s.user, nil
}

type securityTestUsers struct{ user db.UserRecord }

func (s securityTestUsers) ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error) {
	return s.user, nil
}

type securityTestOIDC struct{ revocationErr error }

func (securityTestOIDC) AuthorizationURL(_ context.Context, state, _, _ string) (string, error) {
	return "https://dex.example.test/auth?state=" + url.QueryEscape(state), nil
}

func (securityTestOIDC) Exchange(context.Context, string, string, string) (session.OIDCLogin, error) {
	return session.OIDCLogin{}, errors.New("not used")
}

func (securityTestOIDC) CurrentSession(_ context.Context, proof string, _ bool) (session.AuthoritySession, error) {
	if proof != "native-session-proof" {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	return session.AuthoritySession{ID: "test-native-session", Subject: "test-native-subject", IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(2 * time.Hour)}, nil
}
func (s securityTestOIDC) RevokeBrowserSession(context.Context, string) error { return s.revocationErr }

func securityTestBinding(record *db.SessionRecord) {
	record.DexSessionID = "test-native-session"
	flowHash := sha256.Sum256(record.TokenHash)
	record.BrowserFlowHash = flowHash[:]
}

func newSecurityTestSession(t *testing.T) (*session.Service, string, db.UserRecord) {
	return newSecurityTestSessionWithPasswordGate(t, true)
}

func newSecurityTestSessionWithPasswordGate(t *testing.T, passwordChangeRequired bool) (*session.Service, string, db.UserRecord) {
	return newSecurityTestSessionWithAuthority(t, passwordChangeRequired, securityTestOIDC{})
}

func newSecurityTestSessionWithAuthority(t *testing.T, passwordChangeRequired bool, authority session.BrowserAuthority) (*session.Service, string, db.UserRecord) {
	t.Helper()
	key, err := secrets.NewMasterKey([]byte(strings.Repeat("k", secrets.MasterKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	user := db.UserRecord{ID: uuid.New(), Email: "admin@example.test", DisplayName: "Admin", Status: "active", MustChangePassword: passwordChangeRequired}
	plainToken := []byte(strings.Repeat("t", 32))
	tokenHash := sha256.Sum256(plainToken)
	now := time.Now().UTC()
	sessions := &securityTestSessions{user: user, record: db.SessionRecord{
		TokenHash: tokenHash[:], UserID: user.ID, CSRFSecret: []byte(strings.Repeat("c", 32)),
		ExpiresAt: now.Add(2 * time.Hour),
	}}
	securityTestBinding(&sessions.record)
	service, err := session.NewService(securityTestStates{}, sessions, securityTestUsers{user: user}, key, securityTestOIDC{}, session.Config{
		AdmissionLocker: securityTestLocker{},
		Authority:       authority, LoginStateTimeout: 5 * time.Minute, CookieName: "izena_session",
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, base64.RawURLEncoding.EncodeToString(plainToken), user
}

func securitySessionCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func TestLoginHandlerSetsBrowserBindingCookie(t *testing.T) {
	sessions, _, _ := newSecurityTestSession(t)
	cfg := &config.Config{PublicURL: "https://izena.example.test", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	browserFlowCookie := initializeSecurityBrowserFlow(t, cfg)
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, cfg.PublicURL+"/auth/login?return_to=%2F", nil)
	request.AddCookie(browserFlowCookie)
	recorder := httptest.NewRecorder()

	loginHandler(cfg, sessions).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("login status = %d, want %d", recorder.Code, http.StatusFound)
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil || location.Query().Get("state") == "" {
		t.Fatalf("login redirect = %q, want state", recorder.Header().Get("Location"))
	}
	var bindingCookie *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == loginStateCookieName(location.Query().Get("state"), cfg) {
			bindingCookie = cookie
		}
	}
	if bindingCookie == nil || bindingCookie.Value == "" || !bindingCookie.HttpOnly || bindingCookie.SameSite != http.SameSiteLaxMode || !bindingCookie.Secure || !strings.HasPrefix(bindingCookie.Name, "__Host-") || bindingCookie.Path != "/" || bindingCookie.Domain != "" {
		t.Fatal("login binding cookie is missing or has invalid security attributes")
	}
	if browserFlowCookie == nil || !validBrowserFlow(browserFlowCookie.Value) || !browserFlowCookie.HttpOnly || !strings.HasPrefix(browserFlowCookie.Name, "__Host-") || browserFlowCookie.Path != "/" || browserFlowCookie.Domain != "" {
		t.Fatal("browser flow cookie is missing or has invalid security attributes")
	}
}

func TestLoginCookieSecurityComesFromCanonicalPublicURL(t *testing.T) {
	sessions, _, _ := newSecurityTestSession(t)
	tests := []struct {
		name       string
		publicURL  string
		wantSecure bool
	}{
		{name: "HTTPS public origin remains secure behind an HTTP-facing proxy", publicURL: "https://izena.example.test", wantSecure: true},
		{name: "development HTTP origin remains non-secure despite spoofed HTTPS proxy headers", publicURL: "http://localhost:8080", wantSecure: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{PublicURL: test.publicURL, Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
			request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth/login?return_to=%2F", nil)
			origin, _ := url.Parse(test.publicURL)
			request.Host = origin.Host
			flowCookie := initializeSecurityBrowserFlow(t, cfg)
			request.AddCookie(flowCookie)
			request.Header.Set("Forwarded", "proto=https;host=attacker.example.test")
			request.Header.Set("X-Forwarded-Host", "attacker.example.test")
			request.Header.Set("X-Forwarded-Proto", "https")
			recorder := httptest.NewRecorder()

			loginHandler(cfg, sessions).ServeHTTP(recorder, request)

			cookies := recorder.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Secure != test.wantSecure || flowCookie.Secure != test.wantSecure {
				t.Fatalf("login cookie security mismatch, want Secure=%t", test.wantSecure)
			}
		})
	}
}

func TestEffectiveSessionCookieNameUsesHostPrefixForSecureOrigins(t *testing.T) {
	if got := effectiveSessionCookieName(&config.Config{PublicURL: "https://izena.example.test"}); got != "__Host-izena_session" {
		t.Fatalf("secure session cookie name = %q", got)
	}
	if got := effectiveSessionCookieName(&config.Config{PublicURL: "http://localhost:8080"}); got != "izena_session" {
		t.Fatalf("development session cookie name = %q", got)
	}
}

func TestPasswordChangeGateAndCSRFUseProblemDetails(t *testing.T) {
	sessions, token, _ := newSecurityTestSession(t)
	const publicURL = "https://izena.example.test"
	policies, err := buildAuthenticationPolicies(loadOpenAPIContract())
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	next := func(ctx context.Context, writer http.ResponseWriter, _ *http.Request, _ any) (any, error) {
		browser, ok := session.BrowserSessionFromContext(ctx)
		principal, authorized := requestPrincipal(ctx)
		if !ok || !authorized || principal != authz.User(browser.User.ID.String()) || !browser.User.MustChangePassword {
			t.Fatal("middleware did not pass the password-gated browser principal")
		}
		called++
		writer.WriteHeader(http.StatusOK)
		return nil, nil
	}
	serve := func(operation string, request *http.Request) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler := strictSessionMiddleware(policies, sessions, publicURL, nil, nil)(next, operation)
		if _, err := handler(request.Context(), recorder, request, nil); err != nil {
			httpserver.WriteError(recorder, request, err)
		}
		return recorder
	}

	// The matched operation owns admission, even if a request carries an allowed-looking path.
	for _, operation := range []string{"ListEnvironments", "CreateUser"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/session", nil)
		request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
		request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
		assertProblem(t, serve(operation, request), http.StatusForbidden, "password_change_required")
	}

	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/session", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder := serve("GetSession", request)
	if recorder.Code != http.StatusOK || called != 1 {
		t.Fatalf("session status = %d, handler calls = %d, want allowed session read", recorder.Code, called)
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder = serve("ChangeMyPassword", request)
	assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", "https://evil.example.test")
	request.Header.Set("X-Forwarded-Host", "izena.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder = serve("ChangeMyPassword", request)
	assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")
	if called != 1 {
		t.Fatal("CSRF rejection reached the password handler")
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", strings.NewReader(`{"new_password":"a valid replacement"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", publicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder = serve("ChangeMyPassword", request)
	if recorder.Code != http.StatusOK || called != 2 {
		t.Fatalf("password change status = %d, handler calls = %d, want allowed mutation", recorder.Code, called)
	}
}

func TestSessionActivityRequiresBoundNativeSessionAndCSRF(t *testing.T) {
	sessions, token, _ := newSecurityTestSession(t)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	server := newHTTPServer(cfg, context.Background(), httpDependencies{Sessions: sessions})
	for _, test := range []struct {
		name   string
		native bool
		csrf   bool
		origin string
		status int
	}{
		{name: "missing native proof", csrf: true, origin: cfg.PublicURL, status: http.StatusUnauthorized},
		{name: "missing csrf", native: true, origin: cfg.PublicURL, status: http.StatusForbidden},
		{name: "cross origin", native: true, csrf: true, origin: "https://other.example.test", status: http.StatusForbidden},
		{name: "valid during required password change", native: true, csrf: true, origin: cfg.PublicURL, status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/session/activity", nil)
			request.Header.Set("Origin", test.origin)
			request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
			if test.native {
				request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
			}
			if test.csrf {
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
			}
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("activity status = %d, want %d", recorder.Code, test.status)
			}
		})
	}
}

func TestLogoutRejectsCrossOriginCookieMutation(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/logout", nil)
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", "https://evil.example.test")
	request.Header.Set("Forwarded", "proto=https;host=izena.example.test")
	request.Header.Set("X-Forwarded-Host", "izena.example.test")
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder := httptest.NewRecorder()

	logoutHandler(cfg, sessions).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("logout status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

func TestLogoutAcceptsSameOriginCookieMutation(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/logout", nil)
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.Header.Set("Origin", cfg.PublicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder := httptest.NewRecorder()

	logoutHandler(cfg, sessions).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("logout status = %d, want %d", recorder.Code, http.StatusSeeOther)
	}
	if got := recorder.Header().Get("Location"); got != "/session/ended?reason=signed_out" {
		t.Fatalf("logout redirect = %q, want signed-out confirmation", got)
	}
}

func TestHTTPServerAppliesBrowserSecurityHeadersToSPAAPIAndAuth(t *testing.T) {
	sessions, _, _ := newSecurityTestSession(t)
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
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	server := newHTTPServer(cfg, context.Background(), httpDependencies{Sessions: sessions, Users: newSessionTestUsers(t)})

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
				request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
				request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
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
				request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
				request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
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

func TestBrowserCSPPathExcludesDexOnly(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{path: "/", want: true},
		{path: "/auth", want: false},
		{path: "/auth/local/login", want: false},
		{path: "/.well-known/openid-configuration", want: false},
		{path: "/token", want: false},
		{path: "/theme/styles.css", want: false},
		{path: "/auth/login", want: true},
		{path: "/auth/callback", want: true},
		{path: "/session/password-change", want: true},
		{path: "/session/ended", want: true},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, nil)
			if got := isBrowserCSPPath(request); got != test.want {
				t.Fatalf("isBrowserCSPPath(%q) = %t, want %t", test.path, got, test.want)
			}
		})
	}
}

func TestDexRequestDoesNotInitializeTheIzenaBrowserFlow(t *testing.T) {
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	server := newHTTPServer(cfg, t.Context(), httpDependencies{Authentication: &dex.Runtime{}})
	response := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/auth", nil)
	server.Handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == browserFlowCookieName(cfg) {
			t.Fatal("Dex route initialized an Izena browser flow")
		}
	}
}

func TestMountDexRoutesKeepsApplicationAuthRoutesExact(t *testing.T) {
	router := chi.NewRouter()
	mountDexRoutes(router, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/auth/dex/auth" {
			http.NotFound(writer, request)
			return
		}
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
		{path: "/device/code", wantStatus: http.StatusNotFound},
		{path: "/callback", wantStatus: http.StatusTeapot},
		{path: "/callback/google", wantStatus: http.StatusTeapot},
		{path: "/theme/styles.css", wantStatus: http.StatusTeapot},
		{path: "/static/providers.js", wantStatus: http.StatusTeapot},
		{path: "/auth/login", wantStatus: http.StatusAccepted},
		{path: "/auth/callback", wantStatus: http.StatusCreated},
		{path: "/auth/dex/auth", wantStatus: http.StatusNotFound},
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

func TestUserMutationsRequireCSRF(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Sessions: sessions})
	userID := uuid.New().String()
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
	}
	for _, test := range cases {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(context.Background(), test.method, test.path, strings.NewReader(test.body))
			if test.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
			request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, http.StatusForbidden, "csrf_failed")
		})
	}
}

func TestEnvironmentMutationsRequireCSRF(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{
		Sessions: sessions,
	})
	environmentID := uuid.New()
	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/environments", `{"name":"Acme"}`},
		{http.MethodPatch, "/api/v1/environments/" + environmentID.String(), `{"name":"Updated"}`},
		{http.MethodDelete, "/api/v1/environments/" + environmentID.String(), ""},
	}
	for _, test := range cases {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(context.Background(), test.method, test.path, strings.NewReader(test.body))
			if test.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			request.AddCookie(&http.Cookie{
				Name:     sessions.CookieName(),
				Value:    token,
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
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
			sessions, token, _ := newSecurityTestSessionWithAuthority(t, false, authority)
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
			request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
			request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if test.code != "" {
				assertProblem(t, response, test.status, test.code)
			} else if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, test.status, response.Body)
			}
			if checks != 2 || envs.wrote != (test.nativeErr == nil) {
				t.Fatalf("session checks = %d, write = %t", checks, envs.wrote)
			}
		})
	}
}

type mutationSessionAuthority struct {
	securityTestOIDC
	current func(activity bool) error
}

func (a mutationSessionAuthority) CurrentSession(ctx context.Context, proof string, activity bool) (session.AuthoritySession, error) {
	if err := a.current(activity); err != nil {
		return session.AuthoritySession{}, err
	}
	return a.securityTestOIDC.CurrentSession(ctx, proof, activity)
}

type securityTestEnvironmentMutation struct {
	environmentService
	locker locking.Locker
	wrote  bool
}

func (e *securityTestEnvironmentMutation) Create(ctx context.Context, _ authz.Principal, name string) (environment.Environment, error) {
	err := e.locker.Lock(ctx, func(context.Context) error {
		e.wrote = true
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

func TestAdvertisedFutureRouteStillRequiresAuthentication(t *testing.T) {
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/environments/"+uuid.NewString()+"/servers", nil)
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusUnauthorized, "authentication_required")
}

func TestAuthorizationHeaderDoesNotFallBackToCookieSession(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Sessions: sessions})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/session", nil)
	request.Header.Set("Authorization", "Bearer malformed")
	request.AddCookie(&http.Cookie{Name: sessions.CookieName(), Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	recorder := httptest.NewRecorder()

	server.Handler.ServeHTTP(recorder, request)

	assertProblem(t, recorder, http.StatusUnauthorized, "authentication_required")
}

func TestAuthenticationPolicyRejectsBearerOnBrowserOnlyOperation(t *testing.T) {
	policies, err := buildAuthenticationPolicies(loadOpenAPIContract())
	if err != nil {
		t.Fatalf("buildAuthenticationPolicies() error = %v", err)
	}
	called := false
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		called = true
		return nil, nil
	}
	handler := strictSessionMiddleware(policies, nil, "https://izena.example.test", securityTestBearer{principal: authz.ServiceAccount("sa-1")}, nil)(next, "ChangeMyPassword")
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", nil)
	request.Header.Set("Authorization", "Bearer test")
	_, err = handler(context.Background(), httptest.NewRecorder(), request, nil)
	if !errors.Is(err, httpserver.ErrAuthenticationRequired) {
		t.Fatalf("middleware error = %v, want authentication required", err)
	}
	if called {
		t.Fatal("handler was called for a disallowed credential mode")
	}
}

func TestAuthenticationPolicyRejectsMissingCredentialBeforeHandler(t *testing.T) {
	policies, err := buildAuthenticationPolicies(loadOpenAPIContract())
	if err != nil {
		t.Fatalf("buildAuthenticationPolicies() error = %v", err)
	}
	called := false
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		called = true
		return nil, nil
	}
	handler := strictSessionMiddleware(policies, nil, "https://izena.example.test", nil, nil)(next, "CreateZone")
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/environments/environment/servers/server/zones", nil)
	_, err = handler(context.Background(), httptest.NewRecorder(), request, nil)
	if !errors.Is(err, httpserver.ErrAuthenticationRequired) {
		t.Fatalf("middleware error = %v, want authentication required", err)
	}
	if called {
		t.Fatal("handler was called without credentials")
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
	policies, err := buildAuthenticationPolicies(loadOpenAPIContract())
	if err != nil {
		t.Fatalf("buildAuthenticationPolicies() error = %v", err)
	}
	var got authz.Principal
	next := func(ctx context.Context, _ http.ResponseWriter, _ *http.Request, _ any) (any, error) {
		got, _ = requestPrincipal(ctx)
		if _, ok := session.BrowserSessionFromContext(ctx); ok {
			t.Fatal("bearer request received browser session state")
		}
		return nil, nil
	}
	handler := strictSessionMiddleware(policies, nil, "https://izena.example.test", securityTestBearer{principal: authz.ServiceAccount("sa-1")}, nil)(next, "CreateZone")
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/environments/environment/servers/server/zones", nil)
	request.Header.Set("Authorization", "Bearer test")
	if _, err := handler(context.Background(), httptest.NewRecorder(), request, nil); err != nil {
		t.Fatalf("middleware error = %v, want nil", err)
	}
	if got != authz.ServiceAccount("sa-1") {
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
	sessions, _, _ := newSecurityTestSession(t)
	cfg := &config.Config{PublicURL: "http://127.0.0.1:5473", Session: config.SessionConfig{LoginStateTimeout: 5 * time.Minute}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:5473/auth/login?return_to=%2Fdns%3Fzone%3Dexample", nil)
	request.Header.Set("X-Forwarded-Host", "attacker.example.test")
	response := httptest.NewRecorder()
	loginHandler(cfg, sessions).ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "http://127.0.0.1:5473/auth/login?return_to=%2Fdns%3Fzone%3Dexample" {
		t.Fatalf("canonical login redirect: %d %q", response.Code, response.Header().Get("Location"))
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatal("alias received login binding cookies")
	}
	canonical := httptest.NewRequestWithContext(t.Context(), http.MethodGet, response.Header().Get("Location"), nil)
	result := httptest.NewRecorder()
	loginHandler(cfg, sessions).ServeHTTP(result, canonical)
	if result.Code != http.StatusOK || len(result.Result().Cookies()) != 0 {
		t.Fatal("canonical cold login did not wait for browser initialization")
	}
	canonical.AddCookie(initializeSecurityBrowserFlow(t, cfg))
	result = httptest.NewRecorder()
	loginHandler(cfg, sessions).ServeHTTP(result, canonical)
	if result.Code != http.StatusFound || len(result.Result().Cookies()) != 1 {
		t.Fatal("initialized canonical login did not create its state binding")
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
