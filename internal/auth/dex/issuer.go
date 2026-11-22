package dex

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	gosundheit "github.com/AppsFlyer/go-sundheit"
	dexserver "github.com/dexidp/dex/server"
	dexconnectors "github.com/dexidp/dex/server/connectors"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	dexsession "github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/locking"
)

func (i *Runtime) startIssuer(lockContext, serverContext context.Context) error {
	store, err := i.storage.storeBackend()
	if err != nil {
		return err
	}
	secret, ensureErr := i.ensureClient(lockContext, store)
	if ensureErr != nil {
		return ensureErr
	}
	defer clear(secret)
	store, err = i.providerStorage(lockContext, store)
	if err != nil {
		return err
	}
	if err := lockContext.Err(); err != nil {
		return err
	}
	dexSigner, signerErr := (&signer.LocalConfig{KeysRotationPeriod: "24h"}).Open(lockContext, store, 24*time.Hour, time.Now, i.logger)
	if signerErr != nil {
		return fmt.Errorf("configure signer: %w", signerErr)
	}
	health := gosundheit.New()
	serverContext, serverCancel := context.WithCancel(serverContext)
	published := false
	defer func() {
		if !published {
			serverCancel()
		}
	}()
	nativeSessionConfig := &dexsession.Config{CookieName: session.DexCookieName, CookieEncryptionKey: i.sessionKey(secret), AbsoluteLifetime: i.sessionConfig.AbsoluteTimeout, ValidIfNotUsedFor: i.sessionConfig.IdleTimeout}
	server, serverErr := dexserver.NewServer(serverContext, dexserver.Config{
		Issuer:  i.issuerURL,
		Storage: store,
		Web: dexserver.WebConfig{
			WebFS:  dexWebFS,
			Issuer: "Izena",
			Theme:  "izena",
			Extra: map[string]string{
				"primary_oidc_connector_id": i.primaryOIDCConnectorID(),
			},
		},
		Headers:                http.Header{"Content-Security-Policy": []string{dexContentSecurityPolicy}},
		PasswordConnector:      dexconnectors.LocalConnector,
		AllowedGrantTypes:      []string{"authorization_code", "client_credentials"},
		SessionConfig:          nativeSessionConfig,
		SupportedResponseTypes: []string{"code"},
		// Dex also requires a policy object for refresh-token introspection.
		RefreshTokenPolicy: tokens.NewRefreshStrategy(true, 0, 0, 0, nil),
		SkipApprovalScreen: true,
		Logger:             i.logger,
		Signer:             dexSigner,
		HealthChecker:      health,
	})
	if serverErr != nil {
		return &Error{Operation: "configure issuer", Kind: ErrIssuerStartup, cause: serverErr}
	}
	// Dex's local signer logs an initial rotation failure instead of
	// returning it. Probe the resulting key set before publishing the
	// issuer as started; otherwise readiness can become true while every
	// token-signing request fails because no signing key exists.
	if _, signerErr := dexSigner.Algorithm(lockContext); signerErr != nil {
		return fmt.Errorf("initialize signing keys: %w", signerErr)
	}
	i.mu.Lock()
	i.server = server
	issuerURL, _ := url.Parse(i.issuerURL)
	i.browserSessions = &browserSessionAuthority{locker: i.locker, manager: &dexsession.Manager{Storage: store, Config: nativeSessionConfig, Now: time.Now, Logger: i.logger, IssuerURL: dexoauth2.IssuerURL{URL: *issuerURL}}}
	i.serverCancel = serverCancel
	i.clientSecret = append([]byte(nil), secret...)
	published = true
	i.mu.Unlock()
	return nil
}

const (
	clientID         = "izena"
	clientSecretSize = 32
	// Dex's password template has one fixed inline script that disables the
	// submit button. Its source hash allows that behavior without enabling
	// arbitrary inline scripts on credential-entry pages.
	dexContentSecurityPolicy = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self' 'sha256-8L66wXkInDnVEdLxlrsFPaRkqIpBKhVd5kdLxX6AvFk='; style-src 'self'"
)

var (
	ErrInvalidPublicURL  = errors.New("invalid dex public URL")
	ErrIssuerUnavailable = errors.New("dex issuer is unavailable")
	ErrClientConflict    = errors.New("dex client identity conflicts with stored state")
	ErrIssuerStartup     = errors.New("dex issuer startup failed")
)

// Handler returns the mounted Dex issuer handler after Start.
func (i *Runtime) Handler() (http.Handler, error) {
	if i == nil {
		return nil, ErrIssuerUnavailable
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.server == nil {
		return nil, ErrIssuerUnavailable
	}
	server := i.server
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// Provider selection can contact LDAP. Keep those network calls outside
		// the installation-wide lock used by local password resets.
		if i.handleCredentialLogin(writer, request, server) {
			return
		}
		serve := func(ctx context.Context) error {
			server.ServeHTTP(writer, request.WithContext(ctx))
			return nil
		}
		// Dex performs local verification and publishes its native session under
		// the reset lock. The provider probe alone never admits a local session.
		if passwordLoginConnector(request) == dexconnectors.LocalConnector {
			if err := i.locker.WithLock(request.Context(), locking.MembershipMutationLockKey, serve); err != nil {
				http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
			}
			return
		}
		_ = serve(request.Context())
	}), nil
}

// IssuerURL is the stable origin URL used for discovery and redirects.
func (i *Runtime) IssuerURL() string {
	if i == nil {
		return ""
	}
	return i.issuerURL
}

func (i *Runtime) OIDCClient() (*OIDCClient, error) {
	backchannel, err := i.backchannelClient()
	if err != nil {
		return nil, err
	}
	kinds := make(map[string]string, len(i.providers.Providers))
	for _, provider := range i.providers.Providers {
		kinds[provider.ID] = provider.Type
	}
	return &OIDCClient{runtime: i, httpClient: backchannel, connectorKinds: kinds}, nil
}

// withClientSecret gives an OAuth request a short-lived copy of the internal client secret.
func (i *Runtime) withClientSecret(fn func([]byte) error) error {
	i.mu.RLock()
	if len(i.clientSecret) == 0 {
		i.mu.RUnlock()
		return ErrIssuerUnavailable
	}
	secret := append([]byte(nil), i.clientSecret...)
	i.mu.RUnlock()
	defer clear(secret)
	return fn(secret)
}

// Dex's Ent storage requires client display metadata even when the client
// never shows an approval screen.
const clientLogoURL = "/theme/favicon.svg"

func (i *Runtime) ensureClient(ctx context.Context, store dexstorage.Storage) ([]byte, error) {
	client, err := store.GetClient(ctx, clientID)
	allowedConnectors := i.allowedConnectorIDs()
	redirect := i.issuerURL + "/auth/callback"
	switch {
	case errors.Is(err, dexstorage.ErrNotFound):
		entropy := make([]byte, base32.StdEncoding.DecodedLen(clientSecretSize))
		rand.Read(entropy)
		client = dexstorage.Client{
			ID:                clientID,
			Secret:            base32.StdEncoding.EncodeToString(entropy),
			RedirectURIs:      []string{redirect},
			Name:              "Izena",
			LogoURL:           clientLogoURL,
			AllowedConnectors: allowedConnectors,
		}
		clear(entropy)
		if err := store.CreateClient(ctx, client); err != nil {
			return nil, fmt.Errorf("create client: %w", err)
		}
		return []byte(client.Secret), nil
	case err != nil:
		return nil, fmt.Errorf("load client: %w", err)
	}
	if len(client.Secret) != clientSecretSize || len(client.RedirectURIs) != 1 || client.RedirectURIs[0] != redirect {
		return nil, ErrClientConflict
	}
	decoded, err := base32.StdEncoding.DecodeString(client.Secret)
	validSecret := err == nil && len(decoded) == base32.StdEncoding.DecodedLen(clientSecretSize)
	clear(decoded)
	if !validSecret {
		return nil, ErrClientConflict
	}
	if !slices.Equal(client.AllowedConnectors, allowedConnectors) {
		if err := store.UpdateClient(ctx, clientID, func(c dexstorage.Client) (dexstorage.Client, error) {
			c.AllowedConnectors = allowedConnectors
			return c, nil
		}); err != nil {
			return nil, fmt.Errorf("update client policy: %w", err)
		}
	}
	return []byte(client.Secret), nil
}

func (i *Runtime) allowedConnectorIDs() []string {
	providers := i.EnabledProviders()
	ids := make([]string, 0, len(providers))
	for _, provider := range providers {
		ids = append(ids, provider.ID)
	}
	sort.Strings(ids)
	return ids
}

func (i *Runtime) primaryOIDCConnectorID() string {
	for _, provider := range i.providers.Providers {
		if provider.Type == "oidc" {
			return provider.ID
		}
	}
	return ""
}

func (i *Runtime) sessionKey(secret []byte) []byte {
	key := sha256.Sum256(append([]byte("izena:dex:session:v1:"), secret...))
	return key[:]
}

func issuerURLFor(publicURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(publicURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", ErrInvalidPublicURL
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", ErrInvalidPublicURL
	}
	return strings.TrimRight(publicURL, "/"), nil
}
