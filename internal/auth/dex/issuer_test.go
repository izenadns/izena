package dex

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dexidp/dex/server/connectors"
	dextemplates "github.com/dexidp/dex/server/templates"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/secrets"
)

type memoryLocker struct{}

func (memoryLocker) WithAdvisoryLock(ctx context.Context, _ int64, fn func(context.Context) error) error {
	return fn(ctx)
}

func newMemoryIssuer(t *testing.T) *Runtime {
	t.Helper()
	store := &Storage{store: memory.New(slog.Default()), startupTimeout: time.Minute}
	issuer, err := NewRuntime(store, memoryLocker{}, "https://izena.example.test", slog.Default(), config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
	return issuer
}

func TestIssuerRejectsPersistedConnectorDefinitions(t *testing.T) {
	issuer := newMemoryIssuer(t)
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateConnector(t.Context(), dexstorage.Connector{ID: "unconfigured", Type: "oidc", Name: "Unconfigured provider"}); err != nil {
		t.Fatal(err)
	}
	if err := issuer.Start(t.Context()); !errors.Is(err, ErrProviderConfiguration) || issuer.ready() {
		t.Fatal("an issuer with a persisted provider became ready")
	}
	if _, err := issuer.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatal("an issuer with a persisted provider served authentication")
	}
}

func TestIssuerServesDiscoveryAndPersistsClientSecret(t *testing.T) {
	issuer := newMemoryIssuer(t)
	if err := issuer.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/openid-configuration", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	var discovery struct {
		Issuer     string   `json:"issuer"`
		Auth       string   `json:"authorization_endpoint"`
		Token      string   `json:"token_endpoint"`
		Keys       string   `json:"jwks_uri"`
		Grants     []string `json:"grant_types_supported"`
		EndSession string   `json:"end_session_endpoint"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&discovery); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if discovery.Issuer != issuer.IssuerURL() {
		t.Fatalf("issuer = %q, want %q", discovery.Issuer, issuer.IssuerURL())
	}
	sort.Strings(discovery.Grants)
	if !reflect.DeepEqual(discovery.Grants, []string{"authorization_code", "client_credentials"}) {
		t.Fatalf("enabled grants = %v, want only authorization code and client credentials", discovery.Grants)
	}
	refreshRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader("grant_type=refresh_token"))
	refreshRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refreshResponse := httptest.NewRecorder()
	handler.ServeHTTP(refreshResponse, refreshRequest)
	var rejected struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(refreshResponse.Body.Bytes(), &rejected); err != nil {
		t.Fatal(err)
	}
	if refreshResponse.Code != http.StatusBadRequest || rejected.Error != "unsupported_grant_type" {
		t.Fatalf("refresh grant = %d %q, want unsupported grant type", refreshResponse.Code, rejected.Error)
	}
	if discovery.EndSession != issuer.IssuerURL()+"/logout" {
		t.Fatal("Dex session logout endpoint is missing")
	}
	for name, value := range map[string]struct {
		got    string
		suffix string
	}{
		"authorization endpoint": {got: discovery.Auth, suffix: "/auth"},
		"token endpoint":         {got: discovery.Token, suffix: "/token"},
		"jwks endpoint":          {got: discovery.Keys, suffix: "/keys"},
	} {
		if value.got != issuer.IssuerURL()+value.suffix {
			t.Fatalf("%s = %q, want %q", name, value.got, issuer.IssuerURL()+value.suffix)
		}
	}
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatalf("storeBackend() error = %v", err)
	}
	client, err := store.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatalf("GetClient() error = %v", err)
	}
	if len(client.Secret) != clientSecretSize {
		t.Fatalf("client secret length = %d, want %d", len(client.Secret), clientSecretSize)
	}
	decodedSecret, err := base32.StdEncoding.DecodeString(client.Secret)
	if err != nil || len(decodedSecret) != base32.StdEncoding.DecodedLen(clientSecretSize) {
		t.Fatalf("client secret is not the expected Base32 encoding: %v", err)
	}
	if err := issuer.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, err := issuer.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Handler() after close error = %v, want ErrIssuerUnavailable", err)
	}
}

func TestIssuerAppliesCSPToPasswordForm(t *testing.T) {
	issuer := newMemoryIssuer(t)
	if err := issuer.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		if err := issuer.Close(context.Background()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatalf("storeBackend() error = %v", err)
	}
	if err := store.CreateAuthRequest(context.Background(), dexstorage.AuthRequest{
		ID:          "password-form",
		ConnectorID: connectors.LocalConnector,
		Expiry:      time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateAuthRequest() error = %v", err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth/local/login?state=password-form", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("password form status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	policy := recorder.Header().Get("Content-Security-Policy")
	if policy != dexContentSecurityPolicy {
		t.Fatalf("content security policy = %q, want %q", policy, dexContentSecurityPolicy)
	}
	body := recorder.Body.String()
	if !strings.Contains(body, "<form") {
		t.Fatal("password form was not rendered")
	}
	for _, marker := range []string{
		"<title>Sign in – Izena</title>",
		"theme/styles.css",
		"theme-navbar__logo",
		"theme/fonts/space-grotesk-400.woff2",
		"Sign in to Izena",
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("custom Dex page is missing %q", marker)
		}
	}
	_, inlineScript, found := strings.Cut(body, `<script type="text/javascript">`)
	if !found {
		t.Fatal("password form has no inline submit script")
	}
	inlineScript, _, found = strings.Cut(inlineScript, "</script>")
	if !found {
		t.Fatal("password form has an unterminated inline submit script")
	}
	scriptHash := sha256.Sum256([]byte(inlineScript))
	if source := "'sha256-" + base64.StdEncoding.EncodeToString(scriptHash[:]) + "'"; !strings.Contains(policy, source) {
		t.Fatalf("content security policy does not allow password form script source %s", source)
	}

	assetRecorder := httptest.NewRecorder()
	handler.ServeHTTP(assetRecorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/theme/styles.css", nil))
	if assetRecorder.Code != http.StatusOK {
		t.Fatalf("custom Dex theme status = %d, want %d: %s", assetRecorder.Code, http.StatusOK, assetRecorder.Body.String())
	}
	providersRecorder := httptest.NewRecorder()
	handler.ServeHTTP(providersRecorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/static/providers.js", nil))
	if providersRecorder.Code != http.StatusOK {
		t.Fatalf("provider script status = %d, want %d: %s", providersRecorder.Code, http.StatusOK, providersRecorder.Body.String())
	}

	fontRecorder := httptest.NewRecorder()
	handler.ServeHTTP(fontRecorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/theme/fonts/space-grotesk-400.woff2", nil))
	if fontRecorder.Code != http.StatusOK {
		t.Fatalf("custom Dex font status = %d, want %d", fontRecorder.Code, http.StatusOK)
	}
}

func TestIssuerLogoutPages(t *testing.T) {
	_, _, _, pages, err := dextemplates.LoadWebConfig(dextemplates.Config{WebFS: dexWebFS, Issuer: "Izena", Theme: "izena"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, title, backURL    string
		loggedOut, confirmation bool
	}{
		{name: "confirmation", title: "Sign out", confirmation: true},
		{name: "completed", title: "Signed out", loggedOut: true},
		{name: "missing session", title: "No active session"},
		{name: "return link", title: "Signed out", loggedOut: true, backURL: "/session/ended?reason=signed_out"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/logout", nil)
			if err := pages.Logout(request, response, test.backURL, test.loggedOut, test.confirmation); err != nil {
				t.Fatal(err)
			}
			body := response.Body.String()
			if !strings.Contains(body, "<h1 ") || !strings.Contains(body, ">"+test.title+"</h1>") {
				t.Fatalf("logout page is missing its primary heading %q", test.title)
			}
			if strings.Contains(body, "<form") != test.confirmation {
				t.Fatalf("logout confirmation form present = %t, want %t", strings.Contains(body, "<form"), test.confirmation)
			}
			if test.confirmation && (!strings.Contains(body, `method="post" action="/logout"`) || !strings.Contains(body, ">Sign out</button>")) {
				t.Fatal("confirmation must submit sign out to the native logout endpoint")
			}
			if test.backURL != "" && !strings.Contains(body, `href="`+test.backURL+`"`) {
				t.Fatal("completed logout page lost its return link")
			}
		})
	}
}

func TestIssuerRejectsReservedFederatedConnectorID(t *testing.T) {
	issuer := newMemoryIssuer(t)
	providers := config.IdentityProvidersConfig{Providers: []config.IdentityProvider{testLDAPProvider("login", "Conflicting provider")}}
	if _, err := NewRuntime(issuer.storage, issuer.locker, issuer.issuerURL, nil, providers, issuer.sessionConfig); !errors.Is(err, ErrProviderConfiguration) {
		t.Fatalf("NewRuntime() error = %v, want ErrProviderConfiguration", err)
	}
}

func TestIssuerRendersConfiguredProvidersOnUnifiedPasswordForm(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		origin := "http://" + request.Host
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]string{
			"issuer": origin, "authorization_endpoint": origin + "/auth", "token_endpoint": origin + "/token", "jwks_uri": origin + "/keys",
		})
	}))
	t.Cleanup(provider.Close)
	issuer := newMemoryIssuer(t)
	issuer.providers = config.IdentityProvidersConfig{Providers: []config.IdentityProvider{
		testLDAPProvider("directory", "Directory"),
		{ID: "corporate", Name: "Corporate", Type: "oidc", OIDC: &config.OIDCProvider{
			Issuer: provider.URL, ClientID: "izena", ClientSecretFile: "/provider-secret", ClientSecret: secrets.NewSecret([]byte(rand.Text())),
		}},
	}}
	if err := issuer.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		if err := issuer.Close(context.Background()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth?client_id=izena&redirect_uri=https%3A%2F%2Fizena.example.test%2Fauth%2Fcallback&response_type=code&scope=openid&state=provider-page", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusFound || !strings.HasPrefix(recorder.Header().Get("Location"), "/auth/local?") {
		t.Fatalf("unified login status = %d, location = %q; want local password form", recorder.Code, recorder.Header().Get("Location"))
	}

	localRequest := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth/local?client_id=izena&redirect_uri=https%3A%2F%2Fizena.example.test%2Fauth%2Fcallback&response_type=code&scope=openid&state=provider-page", nil)
	localRecorder := httptest.NewRecorder()
	handler.ServeHTTP(localRecorder, localRequest)
	if localRecorder.Code != http.StatusFound {
		t.Fatalf("local connector status = %d, want %d: %s", localRecorder.Code, http.StatusFound, localRecorder.Body.String())
	}
	passwordRecorder := httptest.NewRecorder()
	handler.ServeHTTP(passwordRecorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, localRecorder.Header().Get("Location"), nil))
	if passwordRecorder.Code != http.StatusOK {
		t.Fatalf("password form status = %d, want %d: %s", passwordRecorder.Code, http.StatusOK, passwordRecorder.Body.String())
	}
	passwordBody := passwordRecorder.Body.String()
	for _, marker := range []string{"theme-federated-providers", "static/providers.js", `data-primary-oidc-id="corporate"`} {
		if !strings.Contains(passwordBody, marker) {
			t.Fatalf("password form is missing %q", marker)
		}
	}
}

func TestIssuerReplicasReuseClientSecretAndSession(t *testing.T) {
	ctx := t.Context()
	first := newMemoryIssuer(t)
	if err := first.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close(context.Background()) })
	store, err := first.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	native := dexstorage.AuthSession{
		ID: dexstorage.NewID(), Secret: dexstorage.NewID(), UserID: "user", ConnectorID: "local",
		ClientStates: map[string]*dexstorage.ClientAuthState{clientID: {AuthenticatedAt: now, LastActivity: now}},
		CreatedAt:    now, LastActivity: now, IdleExpiry: now.Add(time.Hour), AbsoluteExpiry: now.Add(12 * time.Hour),
	}
	if err := store.CreateAuthSession(ctx, native); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	first.browserSessions.manager.SetCookie(writer, native.ID, native.Secret, false)
	proof := writer.Result().Cookies()[0].Value

	// Both replicas use the same Dex backend, with independent runtime state.
	secondStorage := &Storage{store: store, startupTimeout: first.storage.startupTimeout}
	second, err := NewRuntime(secondStorage, first.locker, first.issuerURL, nil, first.providers, first.sessionConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close(context.Background()) })
	if err := first.withClientSecret(func(firstSecret []byte) error {
		return second.withClientSecret(func(secondSecret []byte) error {
			if !bytes.Equal(firstSecret, secondSecret) {
				t.Fatal("issuer replicas did not reuse the Dex client secret")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	current, err := second.CurrentSession(ctx, proof, false)
	if err != nil || current.ID != native.ID {
		t.Fatal("second replica did not accept the existing Dex session", err)
	}
}

func TestIssuerRejectsInvalidStoredClient(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*dexstorage.Client)
	}{
		{"short secret", func(client *dexstorage.Client) { client.Secret = "short" }},
		{"invalid base32", func(client *dexstorage.Client) { client.Secret = strings.Repeat("!", clientSecretSize) }},
		{"different redirect", func(client *dexstorage.Client) {
			client.RedirectURIs = []string{"https://other.example.test/auth/callback"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuer := newMemoryIssuer(t)
			store, err := issuer.storage.storeBackend()
			if err != nil {
				t.Fatal(err)
			}
			client := dexstorage.Client{
				ID:           clientID,
				Secret:       base32.StdEncoding.EncodeToString(make([]byte, base32.StdEncoding.DecodedLen(clientSecretSize))),
				RedirectURIs: []string{issuer.issuerURL + "/auth/callback"},
			}
			test.change(&client)
			if err := store.CreateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			if err := issuer.Start(t.Context()); !errors.Is(err, ErrClientConflict) || issuer.ready() {
				t.Fatalf("invalid stored client was not rejected: %v", err)
			}
			retained, err := store.GetClient(t.Context(), clientID)
			if err != nil || retained.Secret != client.Secret {
				t.Fatal("issuer replaced the stored client secret")
			}
		})
	}
}

func TestIssuerConcurrentStartIsIdempotent(t *testing.T) {
	issuer := newMemoryIssuer(t)
	errs := make(chan error, 2)
	var group sync.WaitGroup
	group.Add(2)
	for range 2 {
		go func() {
			defer group.Done()
			errs <- issuer.Start(context.Background())
		}()
	}
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Start() error = %v", err)
		}
	}
	if err := issuer.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

type failingKeysStorage struct {
	dexstorage.Storage
}

func (failingKeysStorage) GetKeys(context.Context) (dexstorage.Keys, error) {
	return dexstorage.Keys{}, errors.New("signing keys unavailable")
}

func (failingKeysStorage) UpdateKeys(context.Context, func(dexstorage.Keys) (dexstorage.Keys, error)) error {
	return errors.New("signing keys unavailable")
}

func TestIssuerFailsBeforeReadyWhenSigningKeysCannotBeLoaded(t *testing.T) {
	issuer := newMemoryIssuer(t)
	issuer.storage.mu.Lock()
	issuer.storage.store = failingKeysStorage{Storage: issuer.storage.store}
	issuer.storage.mu.Unlock()

	if err := issuer.Start(context.Background()); !errors.Is(err, ErrIssuerStartup) {
		t.Fatalf("Start() error = %v, want ErrIssuerStartup", err)
	}
	if _, err := issuer.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Handler() after signer failure = %v, want ErrIssuerUnavailable", err)
	}
	if _, err := issuer.storage.storeBackend(); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("storage after signer failure = %v, want ErrStorageUnavailable", err)
	}
}

func TestIssuerRejectsInvalidPublicURL(t *testing.T) {
	store := &Storage{store: memory.New(slog.Default())}
	for _, value := range []string{"", "ftp://izena.example.test", "https://izena.example.test/?unsafe=1", "https://izena.example.test/izena", "https://user:pass@izena.example.test"} {
		if _, err := NewRuntime(store, memoryLocker{}, value, nil, config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour}); !errors.Is(err, ErrInvalidPublicURL) {
			t.Errorf("NewRuntime(%q) error = %v, want ErrInvalidPublicURL", value, err)
		}
	}
}
