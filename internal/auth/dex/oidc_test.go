package dex

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/storage"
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
		query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) || query.Get("code_challenge_method") != "S256" {
		t.Fatal("directory authorization request omitted the provider, reauthentication, nonce, or PKCE challenge")
	}
	store := issuer.currentIssuer().store
	for _, test := range []struct {
		nonce    string
		groups   []string
		verified bool
	}{
		{"request-nonce", []string{"operators"}, true},
		{"another-login", []string{"operators"}, true},
		{"request-nonce", nil, true},
		{"request-nonce", []string{"operators"}, false},
	} {
		code, sessionID, userID := uuid.NewString(), uuid.NewString(), uuid.New()
		if err := store.CreateUserIdentity(t.Context(), storage.UserIdentity{
			UserID: userID.String(), ConnectorID: "ldap", Claims: storage.Claims{Groups: test.groups},
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateAuthCode(t.Context(), storage.AuthCode{
			ID: code, SessionID: sessionID, ClientID: clientID, RedirectURI: issuer.issuerURL + "/auth/callback",
			Nonce: query.Get("nonce"), Scopes: strings.Fields(query.Get("scope")), ConnectorID: "ldap",
			Claims: storage.Claims{UserID: userID.String(), Username: "Directory profile", Email: "user@example.test", EmailVerified: test.verified, Groups: []string{"operators"}},
			Expiry: time.Now().Add(time.Minute), PKCE: storage.PKCE{CodeChallenge: query.Get("code_challenge"), CodeChallengeMethod: query.Get("code_challenge_method")},
		}); err != nil {
			t.Fatal(err)
		}
		result, err := issuer.Exchange(t.Context(), code, verifier, test.nonce)
		if !test.verified || test.nonce != query.Get("nonce") || len(test.groups) == 0 {
			if !errors.Is(err, session.ErrLoginFailed) {
				t.Fatal("callback accepted stale or unverified claims", err)
			}
			continue
		}
		if err != nil || result.SessionID != sessionID || result.Identity.AccountID != userID.String() ||
			result.Identity.Provider != "ldap" || result.Identity.Email != "user@example.test" || result.Identity.DisplayName != "Directory profile" || !result.Identity.EmailVerified || !slices.Equal(result.Identity.Groups, test.groups) {
			t.Fatal("callback did not map the verified Dex session and user", err)
		}
	}
}
