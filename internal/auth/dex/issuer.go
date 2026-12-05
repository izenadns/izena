package dex

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	dexserver "github.com/dexidp/dex/server"
	"github.com/dexidp/dex/server/apiserver"
	dexoauth "github.com/dexidp/dex/server/oauth2"
	dexsession "github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/auth/session"
	"golang.org/x/oauth2"
)

func (i *Runtime) startIssuer(lockContext, serverContext context.Context, pending *runningIssuer) error {
	if err := lockContext.Err(); err != nil {
		return dexLifecycleError(ErrStorageStartup, err)
	}
	store := pending.store
	providers := i.EnabledProviders()
	if len(providers) == 0 {
		return ErrProviderConfiguration
	}
	client := dexstorage.Client{
		ID: clientID, Name: "Izena", LogoURL: clientLogoURL, Secret: i.browserClientSecret,
		RedirectURIs:      []string{i.issuerURL + "/auth/callback"},
		AllowedConnectors: providers,
	}
	webOptions := make(map[string]string)
	for _, provider := range providers {
		if provider == "oidc" {
			webOptions["primary_oidc_connector_id"] = provider
		} else {
			pending.passwordConnectors = append(pending.passwordConnectors, provider)
		}
	}
	if len(pending.passwordConnectors) > 0 {
		webOptions["preferred_password_id"] = pending.passwordConnectors[0]
	}
	providerStore, err := i.providerStorage(lockContext, store, providers)
	if err != nil {
		return err
	}
	if err := lockContext.Err(); err != nil {
		return err
	}
	// The fixed rotation period and Dex's default RSA algorithm are valid at construction.
	dexSigner, _ := (&signer.LocalConfig{KeysRotationPeriod: "24h"}).Open(lockContext, store, 24*time.Hour, time.Now, i.logger)
	nativeSessionConfig := &dexsession.Config{CookieName: session.BrowserCookieName(i.issuerURL), CookieEncryptionKey: i.browserCookieKey, AbsoluteLifetime: i.sessionConfig.AbsoluteTimeout, ValidIfNotUsedFor: i.sessionConfig.IdleTimeout}
	pending.server, err = dexserver.NewServer(serverContext, dexserver.Config{
		Issuer:  i.issuerURL,
		Storage: passwordSelectionStorage{Storage: dexstorage.WithStaticClients(providerStore, []dexstorage.Client{client}), userByID: i.application.UserByID},
		Web: dexserver.WebConfig{
			WebFS:  issuerWebAssets{},
			Issuer: "Izena",
			Theme:  "izena",
			Extra:  webOptions,
		},
		Headers:           http.Header{"Content-Security-Policy": []string{dexContentSecurityPolicy}},
		AllowedGrantTypes: []string{dexoauth.GrantTypeAuthorizationCode, dexoauth.GrantTypeClientCredentials},
		SessionConfig:     nativeSessionConfig,
		GCFrequency:       15 * time.Second,
		// Dex also requires a policy object for refresh-token introspection.
		RefreshTokenPolicy: tokens.NewRefreshStrategy(true, 0, 0, 0, nil),
		SkipApprovalScreen: true,
		Logger:             i.logger,
		Signer:             dexSigner,
	})
	if err != nil {
		return fmt.Errorf("configure issuer: %w", dexLifecycleError(ErrIssuerStartup, err))
	}
	// Dex's local signer logs an initial rotation failure instead of
	// returning it. Probe the resulting key set before publishing the
	// issuer as started; otherwise readiness can become true while every
	// token-signing request fails because no signing key exists.
	if _, signerErr := dexSigner.ValidationKeys(lockContext); signerErr != nil {
		return fmt.Errorf("initialize signing keys: %w", dexLifecycleError(ErrIssuerStartup, signerErr))
	}
	issuer := pending.server.Discovery().IssuerURL
	pending.clients = apiserver.NewAPI(store, i.logger, "", nil, nil, nil)
	pending.sessionManager = &dexsession.Manager{Storage: providerStore, Config: nativeSessionConfig, Now: time.Now, Logger: i.logger, IssuerURL: issuer}
	pending.idTokenVerifier = oidc.NewVerifier(issuer.String(), &signer.KeySet{Signer: dexSigner}, &oidc.Config{ClientID: clientID})
	pending.oidcConfig = oauth2.Config{
		ClientID: clientID, ClientSecret: client.Secret, RedirectURL: client.RedirectURIs[0],
		Endpoint: oauth2.Endpoint{AuthURL: issuer.AbsURL("/auth", client.AllowedConnectors[0]), TokenURL: issuer.AbsURL(dexTokenPath)},
		Scopes:   []string{tokens.ScopeOpenID, tokens.ScopeEmail, tokens.ScopeProfile, tokens.ScopeFederatedID, tokens.ScopeGroups},
	}
	return nil
}

const (
	clientID = "izena"
	// Dex's password template has one fixed inline script that disables the
	// submit button. Its source hash allows that behavior without enabling
	// arbitrary inline scripts on credential-entry pages.
	dexContentSecurityPolicy = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self' 'sha256-8L66wXkInDnVEdLxlrsFPaRkqIpBKhVd5kdLxX6AvFk='; style-src 'self'"
)

var (
	ErrIssuerUnavailable = errors.New("dex issuer is unavailable")
	ErrIssuerStartup     = errors.New("dex issuer startup failed")
)

// Handler returns the mounted Dex issuer handler after Start.
func (i *Runtime) Handler() (http.Handler, error) {
	current := i.currentIssuer()
	if current == nil {
		return nil, ErrIssuerUnavailable
	}
	return i.passwordLogin(current.server, current.passwordConnectors, len(i.DirectoryGroupProviders()) > 0), nil
}

// Dex's Ent storage requires client display metadata even when the client
// never shows an approval screen.
const clientLogoURL = "/favicon.svg"
