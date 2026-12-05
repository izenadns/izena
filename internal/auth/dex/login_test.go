package dex

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/connector"
	dexconnectors "github.com/dexidp/dex/server/connectors"
	dextemplates "github.com/dexidp/dex/server/templates"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	directory "github.com/izenadns/izena/internal/identity"
)

func newPasswordLoginRequest(t *testing.T, handler http.Handler, connectorID, email, password string) *http.Request {
	t.Helper()
	query := url.Values{
		"client_id": {clientID}, "redirect_uri": {"https://izena.example.test/auth/callback"},
		"response_type": {"code"}, "scope": {"openid email profile"}, "state": {uuid.NewString()},
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/"+connectorID+"?"+query.Encode(), nil))
	if response.Code != http.StatusFound {
		t.Fatalf("password sign-in initialization returned %d", response.Code)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, response.Header().Get("Location"), strings.NewReader(url.Values{"login": {email}, "password": {password}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

func TestDisabledLocalLoginRejectsPendingRequest(t *testing.T) {
	issuer := newMemoryIssuer(t)
	issuer.providers = config.IdentityProvidersConfig{LDAP: testLDAPProvider(), PasswordMethodOrder: []string{"ldap"}}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	store := issuer.currentIssuer().store
	// Dex may retain a pending authorization request after local sign-in is disabled.
	state := uuid.NewString()
	if err := store.CreateAuthRequest(t.Context(), dexstorage.AuthRequest{ID: state, ClientID: clientID, ConnectorID: "local", Expiry: time.Now().Add(time.Minute), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/local/login?state="+state, nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("disabled local login returned %d, want forbidden", response.Code)
	}
}

func TestBrowserSignInRejectsOfflineAccess(t *testing.T) {
	issuer := newMemoryIssuer(t)
	handler := issuer.passwordLogin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("offline access reached Dex")
	}), []string{"local"}, false)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/local?scope=openid+offline_access", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("offline access returned %d, want bad request", response.Code)
	}
}

type localLoginLocker struct {
	memoryLocker
	before, after func()
	calls         int
	userReads     int
}

func (l *localLoginLocker) UserByID(ctx context.Context, id uuid.UUID) (db.UserRecord, error) {
	l.userReads++
	return l.memoryLocker.UserByID(ctx, id)
}

type countingPasswordStorage struct {
	dexstorage.Storage
	reads       int
	authUpdates int
}

func (s *countingPasswordStorage) GetPassword(ctx context.Context, email string) (dexstorage.Password, error) {
	s.reads++
	return s.Storage.GetPassword(ctx, email)
}

func (s *countingPasswordStorage) UpdateAuthRequest(ctx context.Context, id string, update func(dexstorage.AuthRequest) (dexstorage.AuthRequest, error)) error {
	s.authUpdates++
	return s.Storage.UpdateAuthRequest(ctx, id, update)
}

func (l *localLoginLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	l.calls++
	if l.before != nil {
		l.before()
	}
	err := fn(ctx)
	if l.after != nil {
		l.after()
	}
	return err
}

func TestLocalPasswordVerificationAndSessionPublicationRemainInsideResetLock(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "local fallback session publication"
		if reset {
			name = "password reset while waiting"
		}
		t.Run(name, func(t *testing.T) {
			issuer := newMemoryIssuer(t)
			locker := &localLoginLocker{}
			issuer.application = locker
			issuer.sessionConfig.PasswordMinLength, issuer.sessionConfig.PasswordMaxLength = 12, 72
			if !reset {
				issuer.providers.LDAP = testLDAPProvider()
				issuer.providers.PasswordMethodOrder = []string{"ldap", "local"}
			}
			store, err := issuer.openStorage(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			counted := &countingPasswordStorage{Storage: store}
			issuer.openStorage = fixedIssuerStore(counted)
			if err := issuer.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = issuer.Close(context.Background()) })
			current := issuer.currentIssuer()
			if !reset {
				current.server.Connectors().Set("ldap", dexconnectors.Connector{Type: "ldap", Connector: &directoryPassword{}})
			}
			identity := directory.LocalIdentity{UserID: uuid.New(), Email: "local@example.test"}
			password := []byte(uuid.NewString())
			if err := issuer.Create(t.Context(), identity, password); err != nil {
				t.Fatal(err)
			}
			store = current.store
			handler, err := issuer.Handler()
			if err != nil {
				t.Fatal(err)
			}
			request := newPasswordLoginRequest(t, handler, current.passwordConnectors[0], identity.Email, string(password))
			locker.after = func() {
				sessions, err := store.ListAuthSessions(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if reset && len(sessions) != 0 || !reset && (len(sessions) != 1 || sessions[0].ConnectorID != "local") {
					t.Fatal("local verification or session publication escaped the reset lock")
				}
			}
			locker.before = func() {
				if request.Form == nil {
					t.Fatal("local sign-in acquired the reset lock before reading its form")
				}
				if reset {
					if err := issuer.ReplacePassword(t.Context(), identity, []byte(uuid.NewString())); err != nil {
						t.Fatal(err)
					}
				}
			}
			locker.calls = 0
			response := httptest.NewRecorder()
			counted.reads = 0
			handler.ServeHTTP(response, request)
			if locker.calls != 1 {
				t.Fatal("local sign-in did not acquire the password reset lock")
			}
			if reset && response.Code != http.StatusUnauthorized || !reset && response.Code != http.StatusSeeOther {
				t.Fatalf("local password verification returned %d", response.Code)
			}
			if !reset && counted.reads != 1 {
				t.Fatalf("shared form verified the local password %d times, want once", counted.reads)
			}
			if !reset && locker.userReads != 1 {
				t.Fatalf("shared form loaded the local account %d times, want once", locker.userReads)
			}
			if !reset {
				replay := httptest.NewRecorder()
				handler.ServeHTTP(replay, request)
				if replay.Code != http.StatusBadRequest || replay.Header().Get("Set-Cookie") != "" {
					t.Fatalf("replayed login returned %d and published a second session", replay.Code)
				}
			}
		})
	}
}

type directoryPassword struct {
	valid bool
	calls int
}

func (*directoryPassword) Prompt() string { return "Email" }

func (p *directoryPassword) Login(_ context.Context, _ connector.Scopes, email, _ string) (connector.Identity, bool, error) {
	p.calls++
	return connector.Identity{UserID: "directory-user", Email: email, EmailVerified: true}, p.valid, nil
}

func TestSharedPasswordFormRetriesThroughLDAPOnTheSameAuthorizationRequest(t *testing.T) {
	issuer := newMemoryIssuer(t)
	issuer.providers.LDAP = testLDAPProvider()
	store, err := issuer.openStorage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counted := &countingPasswordStorage{Storage: store}
	issuer.openStorage = fixedIssuerStore(counted)
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	directory := &directoryPassword{}
	issuer.currentIssuer().server.Connectors().Set("ldap", dexconnectors.Connector{Type: "ldap", Connector: directory})
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	const email = "ldap@example.test"
	password := uuid.NewString()
	request := newPasswordLoginRequest(t, handler, "local", email, password)
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, request)
	form := rejected.Body.String()
	if rejected.Code != http.StatusUnauthorized || directory.calls != 1 || counted.authUpdates != 0 || !strings.Contains(form, `action="`+html.EscapeString(request.URL.RequestURI())+`"`) {
		t.Fatalf("rejected shared form returned %d after %d LDAP attempts and %d auth request updates", rejected.Code, directory.calls, counted.authUpdates)
	}
	_, inlineScript, opened := strings.Cut(form, `<script type="text/javascript">`)
	inlineScript, _, closed := strings.Cut(inlineScript, "</script>")
	scriptHash := sha256.Sum256([]byte(inlineScript))
	policy := rejected.Header().Get("Content-Security-Policy")
	if !opened || !closed || !strings.Contains(policy, "'sha256-"+base64.StdEncoding.EncodeToString(scriptHash[:])+"'") || strings.Contains(policy, "'unsafe-inline'") {
		t.Fatal("password form CSP must allow only the fixed inline submit script")
	}
	directory.valid = true
	retry := httptest.NewRequestWithContext(t.Context(), http.MethodPost, request.URL.RequestURI(), strings.NewReader(url.Values{"login": {email}, "password": {password}}.Encode()))
	retry.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accepted := httptest.NewRecorder()
	handler.ServeHTTP(accepted, retry)
	if accepted.Code != http.StatusSeeOther || directory.calls != 2 || counted.authUpdates != 1 || retry.URL.Path != "/auth/local/login" {
		t.Fatalf("shared form retry returned %d after %d LDAP attempts and %d auth request updates", accepted.Code, directory.calls, counted.authUpdates)
	}
	sessions, err := issuer.currentIssuer().store.ListAuthSessions(t.Context())
	if err != nil || len(sessions) != 1 || sessions[0].ConnectorID != "ldap" {
		t.Fatal("fallback did not publish a native session for the authenticated connector")
	}
}

func TestSharedPasswordFormShowsOnlyCredentialsAndOptionalOIDC(t *testing.T) {
	_, _, _, pages, err := dextemplates.LoadWebConfig(dextemplates.Config{
		WebFS: issuerWebAssets{}, Theme: "izena", Extra: map[string]string{"primary_oidc_connector_id": "oidc"},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/local/login", nil)
	response := httptest.NewRecorder()
	backlink := "/auth?nonce=some-nonce&redirect_uri=https%3A%2F%2Fizena.example.test%2Fauth%2Fcallback&state=login-state"
	if err := pages.Password(request, response, request.URL.Path, "", "Email", false, backlink, nil); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	want := `href="/auth/oidc?nonce=some-nonce&amp;redirect_uri=https%3A%2F%2Fizena.example.test%2Fauth%2Fcallback&amp;state=login-state"`
	if !strings.Contains(body, want) {
		t.Fatal("OIDC sign-in link is missing or lost the authorization query")
	}
	if strings.Count(body, "<form ") != 1 || strings.Count(body, "<input ") != 2 || strings.Contains(body, "Account provider") || strings.Contains(body, "LDAP") {
		t.Fatal("expected one two-field password form without a provider selector")
	}
}
