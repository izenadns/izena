package dex

import (
	"context"
	"encoding/json"
	"errors"

	dexldap "github.com/dexidp/dex/connector/ldap"
	dexoidc "github.com/dexidp/dex/connector/oidc"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/identity"
)

var ErrProviderConfiguration = errors.New("dex provider configuration failed")

// EnabledProviders describes the providers available to the browser client.
func (i *Runtime) EnabledProviders() []identity.Provider {
	var providers []identity.Provider
	for _, method := range append(i.providers.EffectivePasswordMethodOrder(), "oidc") {
		if method == "local" {
			providers = append(providers, identity.Provider{ID: "local", Kind: "local"})
			continue
		}
		for _, provider := range i.providers.Providers {
			if provider.Type == method {
				providers = append(providers, identity.Provider{ID: provider.ID, Kind: method})
			}
		}
	}
	return providers
}

// nativeConnector translates the already validated provider manifest.
func (i *Runtime) nativeConnector(p config.IdentityProvider) dexstorage.Connector {
	var wire any
	if p.Type == "oidc" {
		c := p.OIDC
		secret := c.ClientSecret.Bytes()
		defer clear(secret)
		settings := dexoidc.Config{Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: string(secret), RedirectURI: i.issuerURL + "/callback", Scopes: c.Scopes, PKCEChallenge: "S256"}
		if c.RootCAFile != "" {
			settings.RootCAs = []string{c.RootCAFile}
		}
		wire = settings
	} else {
		c := p.LDAP
		secret := c.BindPassword.Bytes()
		defer clear(secret)
		settings := dexldap.Config{Host: c.Host, StartTLS: c.StartTLS, RootCA: c.RootCAFile, BindDN: c.BindDN, BindPW: string(secret)}
		settings.UserSearch.BaseDN, settings.UserSearch.Filter = c.UserSearch.BaseDN, c.UserSearch.Filter
		// All password sign-in uses email addresses, so LDAP searches by its
		// configured email attribute rather than accepting a separate username.
		settings.UserSearch.Username = dexldap.UsernameAttributes{c.UserSearch.EmailAttr}
		settings.UserSearch.IDAttr, settings.UserSearch.EmailAttr, settings.UserSearch.NameAttr = c.UserSearch.IDAttr, c.UserSearch.EmailAttr, c.UserSearch.NameAttr
		wire = settings
	}
	payload, _ := json.Marshal(wire)
	return dexstorage.Connector{ID: p.ID, Name: p.Name, Type: p.Type, Config: payload}
}

func (i *Runtime) providerStorage(ctx context.Context, store dexstorage.Storage) (dexstorage.Storage, error) {
	connectors := []dexstorage.Connector{{ID: "local", Type: "local", Name: "Local password"}}
	for _, provider := range i.providers.Providers {
		stored, err := store.GetConnector(ctx, provider.ID)
		if errors.Is(err, dexstorage.ErrNotFound) {
			// Reserve this ID in Dex across removal and restart. The storage
			// overlay below serves the configured connector with its credentials.
			stored = dexstorage.Connector{ID: provider.ID, Type: provider.Type, Name: "Configured provider", Config: []byte("{}")}
			err = store.CreateConnector(ctx, stored)
		}
		if err != nil {
			return nil, dexLifecycleError(ErrProviderConfiguration, err)
		}
		if stored.Type != provider.Type {
			return nil, ErrProviderConfiguration
		}
		connectors = append(connectors, i.nativeConnector(provider))
	}
	store = dexstorage.WithStaticConnectors(storageWithoutConnectors{store}, connectors)
	// Native sessions may outlive their provider's configuration. Remove
	// them before serving requests so re-adding a provider cannot revive them.
	err := revokeMatchingSessions(ctx, store, func(connectorID, _ string) bool {
		_, err := store.GetConnector(ctx, connectorID)
		return errors.Is(err, dexstorage.ErrNotFound)
	})
	return store, dexLifecycleError(ErrProviderConfiguration, err)
}

type storageWithoutConnectors struct{ dexstorage.Storage }

func (storageWithoutConnectors) ListConnectors(context.Context) ([]dexstorage.Connector, error) {
	return nil, nil
}

func (storageWithoutConnectors) GetConnector(context.Context, string) (dexstorage.Connector, error) {
	return dexstorage.Connector{}, dexstorage.ErrNotFound
}
