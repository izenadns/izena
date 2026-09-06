package dex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	dexldap "github.com/dexidp/dex/connector/ldap"
	dexoidc "github.com/dexidp/dex/connector/oidc"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/config"
)

var ErrProviderConfiguration = errors.New("dex provider configuration failed")

func (i *Runtime) prepareProvider(p config.IdentityProvider) (dexstorage.Connector, error) {
	var wire any
	switch p.Type {
	case "oidc":
		c := p.OIDC
		if c == nil || c.ClientSecret.IsZero() {
			return dexstorage.Connector{}, ErrProviderConfiguration
		}
		secret := c.ClientSecret.Bytes()
		defer clear(secret)
		settings := dexoidc.Config{Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: string(secret), RedirectURI: i.issuerURL + "/callback", Scopes: c.Scopes, PKCEChallenge: "S256"}
		if c.RootCAFile != "" {
			settings.RootCAs = []string{c.RootCAFile}
		}
		wire = settings
	case "ldap":
		c := p.LDAP
		if c == nil || c.BindPassword.IsZero() {
			return dexstorage.Connector{}, ErrProviderConfiguration
		}
		secret := c.BindPassword.Bytes()
		defer clear(secret)
		settings := dexldap.Config{Host: c.Host, StartTLS: c.StartTLS, RootCA: c.RootCAFile, BindDN: c.BindDN, BindPW: string(secret)}
		settings.UserSearch.BaseDN, settings.UserSearch.Filter = c.UserSearch.BaseDN, c.UserSearch.Filter
		// All password sign-in uses email addresses, so LDAP searches by its
		// configured email attribute rather than accepting a separate username.
		settings.UserSearch.Username = dexldap.UsernameAttributes{c.UserSearch.EmailAttr}
		settings.UserSearch.IDAttr, settings.UserSearch.EmailAttr, settings.UserSearch.NameAttr = c.UserSearch.IDAttr, c.UserSearch.EmailAttr, c.UserSearch.NameAttr
		wire = settings
	default:
		return dexstorage.Connector{}, ErrProviderConfiguration
	}
	payload, _ := json.Marshal(wire)
	return dexstorage.Connector{ID: p.ID, Name: p.Name, Type: p.Type, Config: payload}, nil
}

// providerStorage supplies the configured connectors directly to Dex.
func (i *Runtime) providerStorage(ctx context.Context, store dexstorage.Storage) (dexstorage.Storage, error) {
	connectors := []dexstorage.Connector{{ID: "local", Type: "local", Name: "Local password"}}
	configured := map[string]bool{"local": true}
	for _, provider := range i.providers.Providers {
		connector, err := i.prepareProvider(provider)
		if err != nil {
			return nil, err
		}
		connectors = append(connectors, connector)
		configured[connector.ID] = true
	}
	stored, err := store.ListConnectors(ctx)
	if err != nil {
		return nil, ErrProviderConfiguration
	}
	// Dex merges persisted definitions into its static connector list.
	if len(stored) != 0 {
		return nil, fmt.Errorf("%w: persisted connector definitions are unsupported", ErrProviderConfiguration)
	}
	// Native sessions may outlive their provider's configuration. Remove
	// them before serving requests so re-adding a provider cannot revive them.
	if err := revokeMatchingSessions(ctx, store, func(connectorID, _ string) bool {
		return !configured[connectorID]
	}); err != nil {
		return nil, ErrProviderConfiguration
	}
	return dexstorage.WithStaticConnectors(store, connectors), nil
}
