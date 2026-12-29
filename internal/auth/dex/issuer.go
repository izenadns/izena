package dex

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	dexserver "github.com/dexidp/dex/server"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/authflow"
	"github.com/dexidp/dex/server/discovery"
	dexoauth "github.com/dexidp/dex/server/oauth2"
	dexsession "github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/auth/session"
	"golang.org/x/oauth2"
)

const (
	clientID      = "izena"
	clientLogoURL = "/favicon.svg"
)

var (
	ErrIssuerUnavailable = errors.New("dex issuer is unavailable")
	ErrIssuerStartup     = errors.New("dex issuer startup failed")
)

type issuerStorage struct{ storage.Storage }

func (i *Runtime) startIssuer(startup, ctx context.Context, r *runningIssuer) error {
	if err := startup.Err(); err != nil {
		return err
	}
	origin, settings, logger := i.issuerURL, i.sessionConfig, i.logger
	r.providers = i.EnabledProviders()
	if len(r.providers) == 0 {
		return ErrProviderConfiguration
	}
	options := make(map[string]string)
	for _, provider := range r.providers {
		if provider == "oidc" {
			options["primary_oidc_connector_id"] = provider
		} else {
			r.passwordConnectors = append(r.passwordConnectors, provider)
		}
	}
	if len(r.passwordConnectors) > 0 {
		options["preferred_password_id"] = r.passwordConnectors[0]
	}
	r.client = oauth2.Config{
		ClientID: clientID, ClientSecret: i.browserClientSecret,
		RedirectURL: origin + "/auth/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: origin + "/auth/" + r.providers[0], TokenURL: origin + dexTokenPath},
		Scopes:      []string{tokens.ScopeOpenID, tokens.ScopeEmail, tokens.ScopeProfile, tokens.ScopeFederatedID, tokens.ScopeGroups},
	}
	store, err := i.providerStorage(startup, r.store, r.providers)
	if err != nil {
		return err
	}
	if err := startup.Err(); err != nil {
		return err
	}
	store = storage.WithStaticClients(store, []storage.Client{{
		ID: clientID, Secret: r.client.ClientSecret, Name: "Izena", LogoURL: clientLogoURL,
		RedirectURIs: []string{r.client.RedirectURL}, AllowedConnectors: r.providers,
	}})
	sessions := &dexsession.Config{
		CookieName: session.BrowserCookieName(origin), CookieEncryptionKey: i.browserCookieKey,
		ValidIfNotUsedFor: settings.IdleTimeout, AbsoluteLifetime: settings.AbsoluteTimeout,
	}
	r.keys, err = (&signer.LocalConfig{KeysRotationPeriod: "24h"}).Open(startup, r.store, 24*time.Hour, time.Now, logger)
	if err != nil {
		return ErrIssuerUnavailable
	}
	r.server, err = dexserver.NewServer(ctx, dexserver.Config{
		Issuer: origin, Storage: passwordSelectionStorage{Storage: issuerStorage{store}, userByID: i.application.UserByID}, Logger: logger, Signer: r.keys, SessionConfig: sessions,
		Web:                  dexserver.WebConfig{WebFS: issuerWebAssets{}, Issuer: "Izena", Theme: "izena", Extra: options},
		Headers:              http.Header{"Content-Security-Policy": {loginPolicy}},
		AllowedGrantTypes:    []string{dexoauth.GrantTypeAuthorizationCode, dexoauth.GrantTypeClientCredentials},
		RefreshTokenPolicy:   tokens.NewRefreshStrategy(true, 0, 0, 0, nil),
		PKCE:                 authflow.PKCEConfig{Enforce: true, CodeChallengeMethodsSupported: []string{dexoauth.PKCEMethodS256}},
		AuthRequestsValidFor: settings.LoginStateTimeout,
		GCFrequency:          15 * time.Second,
		SkipApprovalScreen:   true,
	})
	// Dex logs a failed initial rotation instead of returning the error.
	if err != nil || !r.hasKeys(startup) || ctx.Err() != nil {
		return ErrIssuerUnavailable
	}
	// Dex advertises device authorization and offline access even when
	// those grants are disabled. Keep its discovery metadata otherwise.
	document := r.server.Discovery().Construct(startup)
	document.Scopes = r.client.Scopes
	r.discovery, err = json.Marshal(struct {
		discovery.Document
		DeviceEndpoint string `json:"device_authorization_endpoint,omitempty"`
	}{Document: document})
	if err != nil {
		return ErrIssuerUnavailable
	}
	r.clients = apiserver.NewAPI(r.store, logger, "", nil, nil, nil)
	r.sessions = dexsession.Manager{Storage: store, Config: sessions, Now: time.Now, Logger: logger, IssuerURL: r.server.Discovery().IssuerURL}
	r.verifier = oidc.NewVerifier(origin, &signer.KeySet{Signer: r.keys}, &oidc.Config{ClientID: clientID})
	return nil
}
