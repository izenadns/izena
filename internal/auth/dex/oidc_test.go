package dex

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/config"
	"golang.org/x/oauth2"
)

func TestDirectoryCallbackRequiresCurrentClaims(t *testing.T) {
	issuer := newMemoryIssuer(t)
	provider := testLDAPProvider()
	provider.GroupSearch = &config.LDAPGroupSearch{
		BaseDN: "ou=groups,dc=example,dc=test", NameAttr: "cn",
		UserMatchers: []config.LDAPGroupUserMatcher{{UserAttr: "DN", GroupAttr: "member"}},
	}
	issuer.providers = config.IdentityProvidersConfig{
		LDAP: provider, PasswordMethodOrder: []string{"ldap"},
	}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	grants := issuer.currentIssuer().server.Discovery().Construct(t.Context()).GrantTypes
	if len(grants) != 2 || !slices.Contains(grants, "authorization_code") || !slices.Contains(grants, "client_credentials") {
		t.Fatalf("unsupported grant configuration: %v", grants)
	}
	verifier := oauth2.GenerateVerifier()
	loginURL, err := issuer.AuthorizationURL(t.Context(), "request-state", "request-nonce", verifier)
	if err != nil {
		t.Fatal(err)
	}
	login, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	query := login.Query()
	if login.Path != "/auth/ldap" || query.Get("max_age") != "0" || query.Get("nonce") != "request-nonce" ||
		query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) {
		t.Fatal("directory authorization request omitted the provider, reauthentication, nonce, or PKCE challenge")
	}
	store := issuer.currentIssuer().store
	for _, test := range []struct {
		nonce  string
		groups []string
	}{
		{"request-nonce", []string{"dns-operators"}},
		{"another-login", []string{"dns-operators"}},
		{"request-nonce", nil},
	} {
		code, sessionID, userID := uuid.NewString(), uuid.NewString(), uuid.New()
		if err := store.CreateUserIdentity(t.Context(), dexstorage.UserIdentity{
			UserID: userID.String(), ConnectorID: "ldap", Claims: dexstorage.Claims{Groups: test.groups},
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateAuthCode(t.Context(), dexstorage.AuthCode{
			ID: code, SessionID: sessionID, ClientID: clientID, RedirectURI: issuer.issuerURL + "/auth/callback",
			Nonce: query.Get("nonce"), Scopes: strings.Fields(query.Get("scope")), ConnectorID: "ldap",
			Claims: dexstorage.Claims{UserID: userID.String(), Email: "user@example.test", EmailVerified: true, Groups: []string{"dns-operators"}},
			Expiry: time.Now().Add(time.Minute), PKCE: dexstorage.PKCE{CodeChallenge: query.Get("code_challenge"), CodeChallengeMethod: query.Get("code_challenge_method")},
		}); err != nil {
			t.Fatal(err)
		}
		result, err := issuer.Exchange(t.Context(), code, verifier, test.nonce)
		if test.nonce != query.Get("nonce") || len(test.groups) == 0 {
			if !errors.Is(err, session.ErrLoginFailed) {
				t.Fatal("callback accepted a mismatched nonce or superseded directory groups", err)
			}
			continue
		}
		if err != nil || result.SessionID != sessionID || result.Identity.AccountID != userID.String() ||
			result.Identity.Provider != "ldap" || !result.Identity.EmailVerified || !slices.Equal(result.Identity.Groups, test.groups) {
			t.Fatal("callback did not map the verified Dex session and user", err)
		}
	}
}
