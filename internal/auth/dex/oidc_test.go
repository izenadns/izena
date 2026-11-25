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
	"golang.org/x/oauth2"
)

func TestOIDCClientBindsCallbackToLoginNonce(t *testing.T) {
	issuer := newMemoryIssuer(t)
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
	if login.Path != "/auth/local" || query.Get("nonce") != "request-nonce" || query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) {
		t.Fatal("authorization request omitted the preferred provider, nonce, or PKCE challenge")
	}
	store := issuer.currentIssuer().store
	for _, nonce := range []string{"request-nonce", "another-login"} {
		code, sessionID, userID := uuid.NewString(), uuid.NewString(), uuid.New()
		if err := store.CreateAuthCode(t.Context(), dexstorage.AuthCode{
			ID: code, SessionID: sessionID, ClientID: clientID, RedirectURI: issuer.issuerURL + "/auth/callback",
			Nonce: query.Get("nonce"), Scopes: strings.Fields(query.Get("scope")), ConnectorID: "local",
			Claims: dexstorage.Claims{UserID: userID.String(), Email: "user@example.test", EmailVerified: true},
			Expiry: time.Now().Add(time.Minute), PKCE: dexstorage.PKCE{CodeChallenge: query.Get("code_challenge"), CodeChallengeMethod: query.Get("code_challenge_method")},
		}); err != nil {
			t.Fatal(err)
		}
		result, err := issuer.Exchange(t.Context(), code, verifier, nonce)
		if nonce != query.Get("nonce") {
			if !errors.Is(err, session.ErrLoginFailed) {
				t.Fatal("callback accepted the wrong login nonce", err)
			}
			continue
		}
		if err != nil || result.SessionID != sessionID || result.Identity.AccountID != userID.String() || result.Identity.ProviderKind != "local" || !result.Identity.EmailVerified {
			t.Fatal("callback did not map the verified Dex session and user", err)
		}
	}
}
