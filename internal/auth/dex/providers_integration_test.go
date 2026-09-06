//go:build integration

package dex

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
)

// The embedded Dex engine and upstream OIDC provider are real. Dex uses its
// supported memory storage to isolate provider configuration from other fixture
// packages; login state, application bindings and BFF sessions use PostgreSQL.
const testBrowserFlow = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestOIDCProviderLoginProjectsIdentityAndCreatesDurableSession(t *testing.T) {
	testProviderLoginSession(t, "oidc")
}

func TestLDAPProviderLoginProjectsIdentityAndCreatesDurableSession(t *testing.T) {
	for _, kind := range []string{"ldaps", "starttls"} {
		t.Run(kind, func(t *testing.T) { testProviderLoginSession(t, kind) })
	}
}

func testProviderLoginSession(t *testing.T, kind string) {
	t.Helper()
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := migrations.NewRunnerWithTimeout(pool, 20*time.Second).Run(ctx); err != nil {
		t.Fatal(err)
	}
	runtime := newMemoryIssuer(t)
	var provider *httptest.Server
	var password string
	connectorID := "corporate-" + kind
	settings := config.IdentityProvider{ID: connectorID, Name: "Corporate", Type: "oidc"}
	if kind == "oidc" {
		var caFile, clientSecret string
		provider, caFile, clientSecret = newOIDCTestProvider(t)
		settings.OIDC = &config.OIDCProvider{Issuer: provider.URL, ClientID: "izena-upstream", ClientSecretFile: "/test-only-secret-reference", ClientSecret: secrets.NewSecret([]byte(clientSecret)), RootCAFile: caFile}
	} else {
		fixture := newLDAPFixture(t, kind == "starttls")
		settings = testLDAPProvider(connectorID, "Corporate")
		settings.LDAP.Host, settings.LDAP.StartTLS, settings.LDAP.RootCAFile = fixture.host, kind == "starttls", fixture.ca
		settings.LDAP.BindPassword = secrets.NewSecret([]byte(fixture.bindPassword))
		password = fixture.userPassword
	}
	runtime.providers = config.IdentityProvidersConfig{Providers: []config.IdentityProvider{settings}}

	if err := runtime.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	oidcClient, err := runtime.OIDCClient()
	if err != nil {
		t.Fatal(err)
	}
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	mutationLocker, err := locking.NewPostgresLocker(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewService(pool, pool, projectionReader{pool}, key, oidcClient, session.Config{AdmissionLocker: mutationLocker, Authority: runtime, LoginStateTimeout: time.Minute, CookieName: "izena_session"})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runtime.Handler()
	if err != nil {
		t.Fatal(err)
	}
	var projectedID uuid.UUID
	var lastToken, lastNativeCookie string
	for attempt := range 2 {
		start, err := sessions.BeginLogin(ctx, testBrowserFlow, "/identities")
		if err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(start.URL)
		if err != nil {
			t.Fatal(err)
		}
		rawState := location.Query().Get("state")
		location.Path = "/auth/" + connectorID
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		var upstreamClient *http.Client
		if provider != nil {
			upstreamClient = provider.Client()
			upstreamClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		}
		for redirects := 0; redirects < 10 && location.Path != "/auth/callback"; redirects++ {
			request := httptest.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
			for _, cookie := range jar.Cookies(location) {
				request.AddCookie(cookie)
			}
			var response *http.Response
			if provider != nil && location.Host == provider.Listener.Addr().String() {
				request.RequestURI = ""
				response, err = upstreamClient.Do(request)
				if err != nil {
					t.Fatal("upstream OIDC authorization failed")
				}
			} else {
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, request)
				response = recorder.Result()
				if response.StatusCode == http.StatusOK && strings.HasSuffix(location.Path, "/login") && password != "" {
					_ = response.Body.Close()
					form := url.Values{"login": {"alice@example.test"}, "password": {password}}
					submit := httptest.NewRequestWithContext(ctx, http.MethodPost, location.String(), strings.NewReader(form.Encode()))
					submit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					for _, cookie := range jar.Cookies(location) {
						submit.AddCookie(cookie)
					}
					recorder = httptest.NewRecorder()
					handler.ServeHTTP(recorder, submit)
					response = recorder.Result()
				}
			}
			jar.SetCookies(location, response.Cookies())
			_ = response.Body.Close()
			if response.StatusCode != http.StatusFound && response.StatusCode != http.StatusSeeOther {
				t.Fatalf("provider flow stopped with status %d", response.StatusCode)
			}
			location, err = location.Parse(response.Header.Get("Location"))
			if err != nil {
				t.Fatal("provider redirect was malformed")
			}
		}
		if location.Path != "/auth/callback" || location.Query().Get("state") != rawState {
			t.Fatal("provider flow did not preserve the browser state")
		}
		for _, cookie := range jar.Cookies(location) {
			if cookie.Name == session.DexCookieName {
				lastNativeCookie = cookie.Value
			}
		}
		result, err := sessions.CompleteLogin(ctx, rawState, location.Query().Get("code"), start.Binding, testBrowserFlow, lastNativeCookie)
		if err != nil {
			t.Fatalf("real provider callback/projection/session failed at %s: %v", session.LoginFailureStage(err), err)
		}
		lastToken = result.Token
		principal, err := sessions.Current(ctx, lastToken, lastNativeCookie)
		if err != nil {
			t.Fatal("durable federated BFF session could not be read")
		}
		if projectedID == uuid.Nil {
			projectedID = principal.User.ID
			t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), projectedID) })
		}
		if principal.User.ID != projectedID || principal.User.IdentityProvider != connectorID || result.MustChangePassword || principal.User.MustChangePassword {
			t.Fatal("provider login did not preserve its application projection")
		}
		if attempt == 0 {
			if _, err := sessions.Logout(ctx, lastToken, principal.CSRFToken); err != nil {
				t.Fatal("logout did not end the Dex session")
			}
			store, err := runtime.storage.storeBackend()
			if err != nil {
				t.Fatal(err)
			}
			remaining, err := store.ListAuthSessions(ctx)
			if err != nil || len(remaining) != 0 {
				t.Fatal("application logout left its native Dex session alive")
			}
		}
	}

	store, err := runtime.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	nativeSessions, err := store.ListAuthSessions(ctx)
	if err != nil || len(nativeSessions) == 0 {
		t.Fatal("Dex did not own the browser session")
	}
	for _, native := range nativeSessions {
		if err := store.DeleteAuthSession(ctx, native.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sessions.Current(ctx, lastToken, lastNativeCookie); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatal("application cookie survived Dex session revocation")
	}
}

type projectionReader struct{ pool *db.Pool }

func (r projectionReader) ByID(ctx context.Context, id uuid.UUID) (db.UserRecord, error) {
	return r.pool.UserByID(ctx, id)
}
func (r projectionReader) ResolveIdentity(ctx context.Context, identity claims.Identity) (db.UserRecord, error) {
	return r.pool.ResolveUserIdentity(ctx, identity)
}

func providerCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provider-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newOIDCTestProvider(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientSecret := uuid.NewString()
	type pendingCode struct{ nonce, challenge string }
	var codes sync.Map
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "code_challenge_methods_supported": []string{"S256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "upstream-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()), "e": "AQAB"}}})
		case "/authorize":
			query := r.URL.Query()
			if query.Get("client_id") != "izena-upstream" || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			code := uuid.NewString()
			codes.Store(code, pendingCode{nonce: query.Get("nonce"), challenge: query.Get("code_challenge")})
			http.Redirect(w, r, query.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {query.Get("state")}}.Encode(), http.StatusFound)
		case "/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			clientID, secret, ok := r.BasicAuth()
			pending, found := codes.LoadAndDelete(r.Form.Get("code"))
			if !ok || clientID != "izena-upstream" || secret != clientSecret || !found {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			code := pending.(pendingCode)
			hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(hash[:]) != code.challenge {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			payload := map[string]any{"iss": server.URL, "aud": "izena-upstream", "sub": "directory:user/123", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": code.nonce, "email": "federated@example.test", "email_verified": true, "name": "Federated user"}
			encoded, err := signUpstreamIDToken(key, payload)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": uuid.NewString(), "token_type": "Bearer", "expires_in": 60, "id_token": encoded})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "provider-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return server, caFile, clientSecret
}

func signUpstreamIDToken(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "upstream-key", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	hash := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		return "", err
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
