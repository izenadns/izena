package dex

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"golang.org/x/oauth2"
)

func TestEmbeddedBackchannelSupportsVerifiedOIDCWithoutPublicNetworking(t *testing.T) {
	runtime := newMemoryIssuer(t)

	client, err := runtime.backchannelClient()
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, runtime.IssuerURL()+"/keys", nil)
	if response, err := client.Do(request); err == nil {
		_ = response.Body.Close()
		t.Fatal("unstarted issuer served the backchannel")
	}
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	if ready, err := runtime.Ready(t.Context()); !ready || err != nil {
		t.Fatal("embedded issuer is not ready")
	}
	oidcClient := &OIDCClient{runtime: runtime, httpClient: client, connectorKinds: map[string]string{"corporate": "oidc", "directory": "ldap"}}
	verifier := oauth2.GenerateVerifier()
	login, err := oidcClient.AuthorizationURL(t.Context(), "request-state", "request-nonce", verifier)
	if err != nil {
		t.Fatalf("discovery through the embedded issuer: %v", err)
	}
	parsed, err := url.Parse(login)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "izena.example.test" || parsed.Path != "/auth" || parsed.Query().Get("nonce") != "request-nonce" {
		t.Fatal("browser authorization URL did not preserve the public issuer and nonce")
	}
	query := parsed.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) {
		t.Fatal("browser authorization URL did not send the S256 challenge")
	}
	if !slices.Contains(strings.Fields(query.Get("scope")), tokens.ScopeFederatedID) {
		t.Fatal("browser authorization URL did not request Dex's federated identity scope")
	}
	store, err := runtime.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	// These are test-only upstream connectors. Codes are created through Dex's
	// supported storage API to isolate issuance/verification from provider login.
	for _, connector := range []string{"corporate", "directory"} {
		if err := store.CreateConnector(t.Context(), dexstorage.Connector{ID: connector, Type: "mockCallback", Name: connector, Config: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	seenSubjects := make(map[string][2]string)
	seenIdentities := make(map[[2]string]string)
	for _, test := range []struct {
		name, verifier, nonce string
		connector, upstream   string
		valid                 bool
	}{
		{name: "valid", verifier: verifier, nonce: "request-nonce", connector: "local", upstream: userID.String(), valid: true},
		{name: "external non-uuid", verifier: verifier, nonce: "request-nonce", connector: "corporate", upstream: "directory:alice/123", valid: true},
		{name: "other connector same upstream", verifier: verifier, nonce: "request-nonce", connector: "directory", upstream: "directory:alice/123", valid: true},
		{name: "stable external subject", verifier: verifier, nonce: "request-nonce", connector: "corporate", upstream: "directory:alice/123", valid: true},
		{name: "external local uuid collision", verifier: verifier, nonce: "request-nonce", connector: "corporate", upstream: userID.String(), valid: true},
		{name: "wrong nonce", verifier: verifier, nonce: "other-nonce", connector: "local", upstream: userID.String()},
		{name: "wrong pkce", verifier: oauth2.GenerateVerifier(), nonce: "request-nonce", connector: "local", upstream: userID.String()},
	} {
		t.Run(test.name, func(t *testing.T) {
			code := uuid.NewString()
			if err := store.CreateAuthCode(t.Context(), dexstorage.AuthCode{
				ID: code, SessionID: uuid.NewString(), ClientID: clientID, RedirectURI: runtime.issuerURL + "/auth/callback",
				Nonce: "request-nonce", Scopes: []string{"openid", "email", "profile", "federated:id"},
				ConnectorID: test.connector, Claims: dexstorage.Claims{UserID: test.upstream, Email: "user@example.test", EmailVerified: true},
				Expiry: time.Now().Add(time.Minute), PKCE: dexstorage.PKCE{CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier), CodeChallengeMethod: "S256"},
			}); err != nil {
				t.Fatal(err)
			}
			login, err := oidcClient.Exchange(t.Context(), code, test.verifier, test.nonce)
			identity := login.Identity
			if test.valid {
				if err != nil || !identity.Valid() || identity.Issuer != runtime.IssuerURL() || identity.ConnectorID != test.connector {
					t.Fatalf("real Dex code exchange and signature verification failed: %v", err)
				}
				if test.connector == "local" && identity.UserID != userID || test.connector != "local" && identity.UpstreamID != test.upstream {
					t.Fatal("verified Dex connector was conflated with a local user")
				}
				namespace := [2]string{test.connector, test.upstream}
				if previous, ok := seenSubjects[identity.Subject]; ok && previous != namespace {
					t.Fatal("different connector identities share a Dex subject")
				}
				if previous, ok := seenIdentities[namespace]; ok && previous != identity.Subject {
					t.Fatal("the same connector identity changed its Dex subject")
				}
				seenSubjects[identity.Subject] = namespace
				seenIdentities[namespace] = identity.Subject
				if _, err := oidcClient.Exchange(t.Context(), code, test.verifier, test.nonce); !errors.Is(err, session.ErrOIDCIdentity) {
					t.Fatal("consumed authorization code was accepted twice")
				}
			} else if !errors.Is(err, session.ErrOIDCIdentity) {
				t.Fatal("invalid nonce or PKCE was accepted")
			}
		})
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := oidcClient.AuthorizationURL(t.Context(), "request-state", "request-nonce", verifier); !errors.Is(err, session.ErrOIDCProvider) {
		t.Fatal("cached discovery allowed a redirect after Dex shut down")
	}
}

func TestEmbeddedBackchannelRejectsOtherOriginsPathsAndRedirects(t *testing.T) {
	calls := 0
	client, err := newBackchannelClient("https://izena.example.test", func() (http.Handler, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.Header().Set("Location", "https://outside.example.test/stolen")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"http://izena.example.test/keys", "https://other.example.test/keys", "https://izena.example.test/auth", "https://izena.example.test/api/v1/users", "https://izena.example.test/%6beys", "https://izena.example.test/keys?redirect=1", "https://user@izena.example.test/keys"} {
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if response, err := client.Do(request); err == nil {
			_ = response.Body.Close()
			t.Fatal("backchannel accepted a request outside its exact endpoint boundary")
		}
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://izena.example.test/keys", nil)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect || calls != 1 {
		t.Fatal("backchannel followed a redirect or dispatched a rejected request")
	}
}

func TestEmbeddedBackchannelBoundsResponsesAndObservesCancellation(t *testing.T) {
	client, err := newBackchannelClient("https://izena.example.test", func() (http.Handler, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, strings.Repeat("x", (1<<20)+1)) }), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://izena.example.test/keys", nil)
	if response, err := client.Do(request); err == nil {
		_ = response.Body.Close()
		t.Fatal("oversized embedded response was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := client.Do(request.WithContext(ctx))
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatal("backchannel ignored request cancellation")
	}
}

func TestEmbeddedBackchannelBoundsRequestsAndCancelsInFlightHandlers(t *testing.T) {
	calls := 0
	cancelInFlight := func() {}
	client, err := newBackchannelClient("https://izena.example.test", func() (http.Handler, error) {
		return http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
			calls++
			cancelInFlight()
			<-request.Context().Done()
		}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request, _ := http.NewRequestWithContext(t.Context(), method, "https://izena.example.test/token", strings.NewReader(strings.Repeat("x", backchannelRequestLimit+1)))
		request.ContentLength = -1 // streaming bodies must also respect the cap
		if response, err := client.Do(request); err == nil {
			_ = response.Body.Close()
			t.Fatal("unsupported method or oversized streaming request accepted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid request reached embedded Dex")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cancelInFlight = cancel
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://izena.example.test/keys", nil)
	response, err := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("in-flight embedded handler did not observe request cancellation")
	}
}

func TestEmbeddedBackchannelRetainsAllIDTokenVerification(t *testing.T) {
	issuer := newMemoryIssuer(t)
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := store.GetKeys(t.Context())
	if err != nil || keys.SigningKey == nil {
		t.Fatal("embedded signer has no signing key")
	}
	signingKey, ok := keys.SigningKey.Key.(crypto.Signer)
	if !ok {
		t.Fatal("embedded signing key does not support signing")
	}
	for _, test := range []struct {
		name, claim string
		value       any
		valid       bool
	}{
		{name: "valid", valid: true},
		{name: "issuer", claim: "iss", value: "https://other.example.test"},
		{name: "audience", claim: "aud", value: "other-client"},
		{name: "expired", claim: "exp", value: time.Now().Add(-time.Hour).Unix()},
		{name: "nonce", claim: "nonce", value: "other-nonce"},
		{name: "subject", claim: "sub", value: dexSubject(t, uuid.NewString(), "local")},
		{name: "signature"},
	} {
		t.Run(test.name, func(t *testing.T) {
			userID := uuid.New()
			claims := map[string]any{"iss": issuer.IssuerURL(), "sid": "native-session", "aud": clientID, "sub": dexSubject(t, userID.String(), "local"), "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": "request-nonce", "federated_claims": map[string]string{"connector_id": "local", "user_id": userID.String()}}
			if test.claim != "" {
				claims[test.claim] = test.value
			}
			header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": keys.SigningKey.KeyID})
			if err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
			digest := sha256.Sum256([]byte(unsigned))
			signature, err := signingKey.Sign(rand.Reader, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			token := unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
			if test.name == "signature" {
				token += "x"
			}
			client, err := newBackchannelClient(issuer.IssuerURL(), func() (http.Handler, error) {
				handler, err := issuer.Handler()
				return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
					if request.URL.Path != "/token" {
						handler.ServeHTTP(w, request)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"id_token": token, "token_type": "Bearer", "access_token": "request-only-value"})
				}), err
			})
			if err != nil {
				t.Fatal(err)
			}
			oidcClient := &OIDCClient{runtime: issuer, httpClient: client, connectorKinds: nil}
			login, err := oidcClient.Exchange(t.Context(), "request-only-value", "request-only-value", "request-nonce")
			identity := login.Identity
			if test.valid {
				if err != nil || identity.UserID != userID {
					t.Fatalf("valid signed ID token rejected: %v", err)
				}
			} else if !errors.Is(err, session.ErrOIDCIdentity) {
				t.Fatal("invalid signed ID token accepted")
			}
		})
	}
}
