package dex

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/dexidp/dex/server/tokens"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"golang.org/x/oauth2"
)

// OIDCClient is the production OIDC adapter for the embedded Dex issuer.
// Discovery uses the explicitly supplied embedded backchannel, independently
// of the public application listener. The provider's verifier still checks issuer,
// audience, signature, expiry, and nonce on every callback.
type OIDCClient struct {
	issuerURL      string
	redirectURL    string
	secret         func(func(clientID string, secret []byte) error) error
	httpClient     *http.Client
	connectorKinds map[string]string

	mu       sync.Mutex
	provider *oidc.Provider
}

type dexIdentityClaims struct {
	SessionID       string                    `json:"sid"`
	Email           string                    `json:"email"`
	EmailVerified   bool                      `json:"email_verified"`
	Name            string                    `json:"name"`
	DisplayName     string                    `json:"preferred_username"`
	FederatedClaims *tokens.FederatedIDClaims `json:"federated_claims"`
}

func oidcIdentityFromClaims(issuer, subject string, value dexIdentityClaims, connectorKinds map[string]string) (claims.Identity, error) {
	if value.FederatedClaims == nil || !claims.ValidKey(issuer) || !claims.ValidKey(subject) || !claims.ValidKey(value.FederatedClaims.ConnectorID) || !claims.ValidKey(value.FederatedClaims.UserID) {
		return claims.Identity{}, session.ErrOIDCIdentity
	}
	federated := value.FederatedClaims
	federatedSubject, err := tokens.GenSubject(federated.UserID, federated.ConnectorID)
	if err != nil || federatedSubject != subject {
		return claims.Identity{}, session.ErrOIDCIdentity
	}
	var userID uuid.UUID
	var providerKind, upstreamID string
	if federated.ConnectorID == "local" {
		userID, err = uuid.Parse(federated.UserID)
		if err != nil || userID == uuid.Nil {
			return claims.Identity{}, session.ErrOIDCIdentity
		}
	} else {
		upstreamID = federated.UserID
		providerKind = connectorKinds[federated.ConnectorID]
		if providerKind != "oidc" && providerKind != "ldap" {
			return claims.Identity{}, session.ErrOIDCIdentity
		}
	}
	name := value.Name
	if name == "" {
		name = value.DisplayName
	}
	return claims.Identity{
		UserID: userID, Issuer: issuer, Subject: subject,
		ConnectorID: federated.ConnectorID, ProviderKind: providerKind, UpstreamID: upstreamID,
		Email: value.Email, EmailVerified: value.EmailVerified, DisplayName: name,
	}, nil
}

func newOIDCClient(issuerURL, redirectURL string, secret func(func(string, []byte) error) error, httpClient *http.Client, connectorKinds map[string]string) (*OIDCClient, error) {
	if strings.TrimSpace(issuerURL) == "" || strings.TrimSpace(redirectURL) == "" || secret == nil || httpClient == nil {
		return nil, session.ErrOIDCProvider
	}
	return &OIDCClient{issuerURL: strings.TrimRight(issuerURL, "/"), redirectURL: redirectURL, secret: secret, httpClient: httpClient, connectorKinds: connectorKinds}, nil
}

func (c *OIDCClient) AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	provider, err := c.providerFor(ctx)
	if err != nil {
		return "", session.ErrOIDCProvider
	}
	var result string
	err = c.secret(func(clientID string, secret []byte) error {
		config := oauth2.Config{ClientID: clientID, ClientSecret: string(secret), Endpoint: provider.Endpoint(), RedirectURL: c.redirectURL, Scopes: []string{tokens.ScopeOpenID, tokens.ScopeEmail, tokens.ScopeProfile, tokens.ScopeFederatedID}}
		result = config.AuthCodeURL(state,
			oauth2.SetAuthURLParam("nonce", nonce),
			oauth2.S256ChallengeOption(verifier),
		)
		return nil
	})
	if err != nil {
		return "", session.ErrOIDCProvider
	}
	return result, nil
}

func (c *OIDCClient) Exchange(ctx context.Context, code, verifier, nonce string) (session.OIDCLogin, error) {
	ctx = oidc.ClientContext(ctx, c.httpClient)
	provider, err := c.providerFor(ctx)
	if err != nil {
		return session.OIDCLogin{}, session.ErrOIDCProvider
	}
	var identity claims.Identity
	var sessionID string
	err = c.secret(func(clientID string, secret []byte) error {
		endpoint := provider.Endpoint()
		endpoint.AuthStyle = oauth2.AuthStyleInHeader
		config := oauth2.Config{ClientID: clientID, ClientSecret: string(secret), Endpoint: endpoint, RedirectURL: c.redirectURL}
		token, exchangeErr := config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		if exchangeErr != nil {
			return exchangeErr
		}
		rawIDToken, ok := token.Extra("id_token").(string)
		if !ok || rawIDToken == "" {
			return session.ErrOIDCIdentity
		}
		idToken, verifyErr := provider.VerifierContext(ctx, &oidc.Config{ClientID: clientID}).Verify(ctx, rawIDToken)
		if verifyErr != nil || idToken.Nonce != nonce {
			return session.ErrOIDCIdentity
		}
		var claims dexIdentityClaims
		if claimsErr := idToken.Claims(&claims); claimsErr != nil {
			return claimsErr
		}
		var identityErr error
		identity, identityErr = oidcIdentityFromClaims(idToken.Issuer, idToken.Subject, claims, c.connectorKinds)
		sessionID = claims.SessionID
		return identityErr
	})
	if err != nil {
		return session.OIDCLogin{}, session.ErrOIDCIdentity
	}
	if sessionID == "" {
		return session.OIDCLogin{}, session.ErrOIDCIdentity
	}
	return session.OIDCLogin{Identity: identity, SessionID: sessionID}, nil
}

func (c *OIDCClient) providerFor(ctx context.Context) (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return c.provider, nil
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c.httpClient), c.issuerURL)
	if err != nil {
		return nil, fmt.Errorf("discover oidc provider: %w", err)
	}
	c.provider = provider
	return provider, nil
}
