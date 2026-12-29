package dex

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/discovery"
	"github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"golang.org/x/net/html"
	"golang.org/x/oauth2"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/secrets"
)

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
	if err := store.CreateAuthRequest(t.Context(), storage.AuthRequest{ID: state, ClientID: clientID, ConnectorID: "local", Expiry: time.Now().Add(time.Minute), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	handler := issuer.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/local/login?state="+state, nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("disabled local login returned %d, want forbidden", response.Code)
	}
}

func TestIssuerDiscoveryAndBrowserAuthorizationPolicy(t *testing.T) {
	issuer := newTestIssuer(t)
	page := getIssuerPage(t, issuer, "/.well-known/openid-configuration", http.StatusOK)
	var document discovery.Document
	if err := json.Unmarshal(page.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	grants := document.GrantTypes
	if len(grants) != 2 || !slices.Contains(grants, "authorization_code") || !slices.Contains(grants, "client_credentials") ||
		!slices.Equal(document.CodeChallengeAlgs, []string{"S256"}) || slices.Contains(document.Scopes, "offline_access") ||
		strings.Contains(page.Body.String(), "device_authorization_endpoint") {
		t.Fatal("discovery advertised unsupported grants, scopes, endpoints or challenge methods")
	}
	if document.UserInfo != issuer.issuerURL+"/userinfo" || document.EndSession != issuer.issuerURL+"/logout" {
		t.Fatal("missing OIDC endpoints")
	}
	getIssuerPage(t, issuer, document.UserInfo, http.StatusUnauthorized)
	getIssuerPage(t, issuer, document.EndSession, http.StatusOK)

	location, err := issuer.AuthorizationURL(t.Context(), rand.Text(), rand.Text(), oauth2.GenerateVerifier())
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	getIssuerPage(t, issuer, document.Auth+"?"+target.RawQuery, http.StatusFound)
	before := time.Now()
	redirect := getIssuerPage(t, issuer, target.String(), http.StatusFound)
	login, err := url.Parse(redirect.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := issuer.currentIssuer().store.GetAuthRequest(t.Context(), login.Query().Get("state"))
	timeout := issuer.sessionConfig.LoginStateTimeout
	if err != nil || auth.Expiry.Before(before.Add(timeout)) || auth.Expiry.After(time.Now().Add(timeout)) {
		t.Fatal("native login request did not use the configured lifetime", err)
	}
	query := target.Query()
	query.Set("scope", query.Get("scope")+" offline_access")
	target.RawQuery = query.Encode()
	getIssuerPage(t, issuer, target.String(), http.StatusBadRequest)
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
	storage.Storage
	reads       int
	authUpdates int
}

func (s *countingPasswordStorage) GetPassword(ctx context.Context, email string) (storage.Password, error) {
	s.reads++
	return s.Storage.GetPassword(ctx, email)
}

func (s *countingPasswordStorage) UpdateAuthRequest(ctx context.Context, id string, update func(storage.AuthRequest) (storage.AuthRequest, error)) error {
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
				current.server.Connectors().Set("ldap", connectors.Connector{Type: "ldap", Connector: &directoryPassword{}})
			}
			identity := identity.LocalIdentity{UserID: uuid.New(), Email: "local@example.test"}
			password := []byte(uuid.NewString())
			if err := issuer.Create(t.Context(), identity, password); err != nil {
				t.Fatal(err)
			}
			store = current.store
			handler := issuer.Handler()
			request := newPasswordLoginRequest(t, startPasswordLogin(t, issuer), identity.Email, string(password))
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
					if err := issuer.ReplacePassword(t.Context(), identity, []byte(uuid.NewString()), false); err != nil {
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
	issuer.currentIssuer().server.Connectors().Set("ldap", connectors.Connector{Type: "ldap", Connector: directory})
	handler := issuer.Handler()
	const email = "ldap@example.test"
	password := uuid.NewString()
	target := startPasswordLogin(t, issuer)
	request := newPasswordLoginRequest(t, target, email, password)
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, request)
	if rejected.Code != http.StatusUnauthorized || directory.calls != 1 || counted.authUpdates != 0 {
		t.Fatalf("rejected shared form returned %d after %d LDAP attempts and %d auth request updates", rejected.Code, directory.calls, counted.authUpdates)
	}
	checkPasswordForm(t, rejected, request.URL.RequestURI())
	checkPasswordScript(t, rejected)
	// A long password bypasses local bcrypt. The LDAP failure must
	// preserve the same form action and state for another attempt.
	reads := counted.reads
	rejected = httptest.NewRecorder()
	handler.ServeHTTP(rejected, newPasswordLoginRequest(t, target, email, strings.Repeat("x", 73)))
	if rejected.Code != http.StatusUnauthorized || directory.calls != 2 || counted.authUpdates != 0 || counted.reads != reads {
		t.Fatal("long LDAP password was verified locally or changed the retry target")
	}
	checkPasswordForm(t, rejected, request.URL.RequestURI())
	directory.valid = true
	retry := newPasswordLoginRequest(t, target, email, password)
	accepted := httptest.NewRecorder()
	handler.ServeHTTP(accepted, retry)
	if accepted.Code != http.StatusSeeOther || directory.calls != 3 || counted.authUpdates != 1 || retry.URL.Path != "/auth/local/login" {
		t.Fatalf("shared form retry returned %d after %d LDAP attempts and %d auth request updates", accepted.Code, directory.calls, counted.authUpdates)
	}
	sessions, err := issuer.currentIssuer().store.ListAuthSessions(t.Context())
	if err != nil || len(sessions) != 1 || sessions[0].ConnectorID != "ldap" {
		t.Fatal("fallback did not publish a native session for the authenticated connector")
	}
}

func TestOIDCLinkStartsASecondVerifiedConnectorRequest(t *testing.T) {
	discovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/dex/.well-known/openid-configuration" {
			http.NotFound(w, req)
			return
		}
		base := "http://" + req.Host + "/dex"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": base, "authorization_endpoint": base + "/authorize",
			"token_endpoint": base + "/token", "jwks_uri": base + "/keys",
		})
	}))
	defer discovery.Close()
	issuer := newMemoryIssuer(t)
	issuer.providers.OIDC = &config.OIDCProvider{
		Issuer: discovery.URL + "/dex", ClientID: "example-fixture",
		ClientSecret: secrets.NewSecret([]byte(rand.Text())), GroupsClaim: "groups",
	}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	location, err := issuer.AuthorizationURL(t.Context(), rand.Text(), rand.Text(), oauth2.GenerateVerifier())
	if err != nil {
		t.Fatal(err)
	}
	start := getIssuerPage(t, issuer, location, http.StatusFound)
	form := getIssuerPage(t, issuer, start.Header().Get("Location"), http.StatusOK)
	switchURL := checkPasswordForm(t, form, start.Header().Get("Location"))
	parsed, err := url.Parse(switchURL)
	if err != nil || parsed.Query().Get("max_age") != "0" {
		t.Fatal("lost the fresh group assertion requirement")
	}
	original, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"state", "nonce", "redirect_uri", "code_challenge"} {
		if want := original.Query().Get(field); want == "" || parsed.Query().Get(field) != want {
			t.Fatalf("switching to OIDC lost %s", field)
		}
	}
	request := getIssuerPage(t, issuer, switchURL, http.StatusFound)
	upstream, err := url.Parse(request.Header().Get("Location"))
	if err != nil || upstream.Path != "/dex/authorize" || upstream.Query().Get("redirect_uri") != issuer.issuerURL+"/callback" || upstream.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("OIDC switch did not reach the configured provider with PKCE")
	}
	stale := parsed.Query()
	stale.Del("max_age")
	getIssuerPage(t, issuer, "/auth/oidc?"+stale.Encode(), http.StatusBadRequest)
}

func getIssuerPage(t *testing.T, issuer *Runtime, target string, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	issuer.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	if w.Code != want {
		t.Fatalf("issuer returned HTTP %d, want %d", w.Code, want)
	}
	return w
}

func startPasswordLogin(t *testing.T, issuer *Runtime) string {
	t.Helper()
	location, err := issuer.AuthorizationURL(t.Context(), rand.Text(), rand.Text(), oauth2.GenerateVerifier())
	if err != nil {
		t.Fatal(err)
	}
	return getIssuerPage(t, issuer, location, http.StatusFound).Header().Get("Location")
}

func newPasswordLoginRequest(t *testing.T, target, email, password string) *http.Request {
	t.Helper()
	form := url.Values{"login": {email}, "password": {password}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

func checkPasswordScript(t *testing.T, page *httptest.ResponseRecorder) {
	t.Helper()
	html := page.Body.String()
	if !strings.Contains(html, `data-submit-lock="izena-password-submit"`) {
		t.Fatal("password page missing its cross-tab submit lock")
	}
	_, tail, open := strings.Cut(html, "<script>")
	script, _, closed := strings.Cut(tail, "</script>")
	digest := sha256.Sum256([]byte(script))
	_, sources, _ := strings.Cut(page.Header().Get("Content-Security-Policy"), "script-src ")
	if !open || !closed || strings.Count(html, "<script") != 1 || sources != "'self' 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'" {
		t.Fatal("password page must restrict inline scripts to its exact submit guard")
	}
}

// checkPasswordForm verifies what the browser will submit and returns the optional OIDC link.
func checkPasswordForm(t *testing.T, page *httptest.ResponseRecorder, target string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	var oidc string
	forms := 0
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		attr := func(key string) string {
			for _, a := range node.Attr {
				if a.Key == key {
					return a.Val
				}
			}
			return ""
		}
		switch node.Data {
		case "form":
			forms++
			if action := attr("action"); !strings.EqualFold(attr("method"), "post") || action != "" && action != target {
				t.Fatal("password form must post back to the same authorization request")
			}
		case "input", "select":
			fields = append(fields, attr("name"))
		case "a":
			if href := attr("href"); strings.HasPrefix(href, "/auth/oidc?") {
				oidc = href
			}
		}
	}
	if forms != 1 || !slices.Equal(fields, []string{"login", "password"}) {
		t.Fatal("expected one shared login and password form")
	}
	return oidc
}
