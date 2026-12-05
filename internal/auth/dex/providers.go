package dex

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	dexldap "github.com/dexidp/dex/connector/ldap"
	dexoidc "github.com/dexidp/dex/connector/oidc"
	dexoauth "github.com/dexidp/dex/server/oauth2"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/config"
)

var ErrProviderConfiguration = errors.New("dex provider configuration failed")

// EnabledProviders describes the providers available to the browser client.
func (i *Runtime) EnabledProviders() []string {
	providers := slices.DeleteFunc(i.providers.EffectivePasswordMethodOrder(), func(method string) bool {
		return method == "ldap" && i.providers.LDAP == nil
	})
	if i.providers.OIDC != nil {
		providers = append(providers, "oidc")
	}
	return providers
}

// DirectoryGroupProviders lists connectors configured to return group claims.
func (i *Runtime) DirectoryGroupProviders() []string {
	var sources []string
	if i.providers.OIDC != nil && i.providers.OIDC.GroupsClaim != "" {
		sources = append(sources, "oidc")
	}
	if slices.Contains(i.EnabledProviders(), "ldap") && i.providers.LDAP.GroupSearch != nil {
		sources = append(sources, "ldap")
	}
	return sources
}

func (i *Runtime) oidcConnector(c *config.OIDCProvider) dexstorage.Connector {
	secret := c.ClientSecret.Bytes()
	defer clear(secret)
	settings := dexoidc.Config{Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: string(secret), RedirectURI: i.issuerURL + "/callback", Scopes: c.Scopes, PKCEChallenge: "S256"}
	// Dex names this setting for the stale-claims risk on refresh. Izena
	// consumes fresh sign-in assertions and does not request refresh tokens.
	settings.InsecureEnableGroups = c.GroupsClaim != ""
	settings.ClaimMapping.GroupsKey = c.GroupsClaim
	settings.OverrideClaimMapping = c.GroupsClaim != ""
	if c.RootCAFile != "" {
		settings.RootCAs = []string{c.RootCAFile}
	}
	payload, _ := json.Marshal(settings) //nolint:gosec // Dex receives this configuration in memory only.
	return dexstorage.Connector{ID: "oidc", Name: "OIDC", Type: "oidc", Config: payload}
}

func ldapConnector(c *config.LDAPProvider) dexstorage.Connector {
	secret := c.BindPassword.Bytes()
	defer clear(secret)
	settings := dexldap.Config{Host: c.Host, StartTLS: c.StartTLS, RootCA: c.RootCAFile, BindDN: c.BindDN, BindPW: string(secret)}
	settings.UserSearch.BaseDN, settings.UserSearch.Filter = c.UserSearch.BaseDN, c.UserSearch.Filter
	// All password sign-in uses email addresses, so LDAP searches by its
	// configured email attribute rather than accepting a separate username.
	settings.UserSearch.Username = dexldap.UsernameAttributes{c.UserSearch.EmailAttr}
	settings.UserSearch.IDAttr, settings.UserSearch.EmailAttr, settings.UserSearch.NameAttr = c.UserSearch.IDAttr, c.UserSearch.EmailAttr, c.UserSearch.NameAttr
	if groups := c.GroupSearch; groups != nil {
		settings.GroupSearch.BaseDN, settings.GroupSearch.Filter, settings.GroupSearch.NameAttr = groups.BaseDN, groups.Filter, groups.NameAttr
		for _, matcher := range groups.UserMatchers {
			settings.GroupSearch.UserMatchers = append(settings.GroupSearch.UserMatchers, dexldap.UserMatcher{UserAttr: matcher.UserAttr, GroupAttr: matcher.GroupAttr})
		}
	}
	payload, _ := json.Marshal(settings) //nolint:gosec // Dex receives this configuration in memory only.
	return dexstorage.Connector{ID: "ldap", Name: "LDAP", Type: "ldap", Config: payload}
}

func (i *Runtime) providerStorage(ctx context.Context, store dexstorage.Storage, enabled []string) (dexstorage.Storage, error) {
	connectors := make([]dexstorage.Connector, 0, len(enabled))
	for _, provider := range enabled {
		switch provider {
		case "local":
			connectors = append(connectors, dexstorage.Connector{ID: "local", Type: "local", Name: "Local password"})
		case "oidc":
			connectors = append(connectors, i.oidcConnector(i.providers.OIDC))
		case "ldap":
			connectors = append(connectors, ldapConnector(i.providers.LDAP))
		}
	}
	for index := range connectors {
		connectors[index].GrantTypes = []string{dexoauth.GrantTypeAuthorizationCode}
	}
	store = dexstorage.WithStaticConnectors(store, connectors)
	// Native sessions may outlive their provider's configuration. Remove
	// them before serving requests so re-adding a provider cannot revive them.
	err := revokeMatchingSessions(ctx, store, func(connectorID, _ string) bool {
		return !slices.Contains(enabled, connectorID)
	})
	return store, dexLifecycleError(ErrProviderConfiguration, err)
}
