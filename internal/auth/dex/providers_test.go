package dex

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"encoding/json"

	dexldap "github.com/dexidp/dex/connector/ldap"
	dexoidc "github.com/dexidp/dex/connector/oidc"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/secrets"
)

func testLDAPProvider(id, name string) config.IdentityProvider {
	return config.IdentityProvider{ID: id, Name: name, Type: "ldap", LDAP: &config.LDAPProvider{
		Host: "ldap.example.test:636", BindDN: "cn=izena,dc=example,dc=test", BindPasswordFile: "/provider-secret", BindPassword: secrets.NewSecret([]byte(uuid.NewString())),
		UserSearch: config.LDAPUserSearch{BaseDN: "ou=people,dc=example,dc=test", IDAttr: "entryUUID", EmailAttr: "mail", NameAttr: "cn"},
	}}
}

func TestProviderConfigurationUsesStaticDexConnectors(t *testing.T) {
	i := newMemoryIssuer(t)
	store, err := i.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	provider := testLDAPProvider("directory", "Directory")
	i.providers.Providers = []config.IdentityProvider{provider}
	for _, name := range []string{"Directory", "Renamed directory"} {
		i.providers.Providers[0].Name = name
		configured, err := i.providerStorage(t.Context(), store)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := configured.GetConnector(t.Context(), provider.ID)
		if err != nil || loaded.Name != name || loaded.Type != "ldap" {
			t.Fatal("Dex did not receive the configured provider")
		}
		if _, err := configured.GetConnector(t.Context(), "retired"); !errors.Is(err, dexstorage.ErrNotFound) {
			t.Fatal("a provider removed from configuration is still visible to Dex")
		}
		if stored, err := store.ListConnectors(t.Context()); err != nil || len(stored) != 0 {
			t.Fatalf("persisted connector count = %d, error = %v, want zero", len(stored), err)
		}
		var ldap dexldap.Config
		if err := json.Unmarshal(loaded.Config, &ldap); err != nil {
			t.Fatal(err)
		}
		if ldap.InsecureNoSSL || ldap.InsecureSkipVerify || ldap.Host != provider.LDAP.Host || ldap.UserSearch.IDAttr != "entryUUID" || len(ldap.UserSearch.Username) != 1 || ldap.UserSearch.Username[0] != provider.LDAP.UserSearch.EmailAttr {
			t.Fatal("LDAP adapter weakened TLS or changed the stable subject mapping")
		}
	}
}

func TestProviderRemovalRevokesOnlyRemovedProviderSessions(t *testing.T) {
	i := newMemoryIssuer(t)
	store, err := i.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	retained := testLDAPProvider("retained", "Retained")
	i.providers.Providers = []config.IdentityProvider{testLDAPProvider("first", "First"), testLDAPProvider("second", "Second"), retained}
	if _, err := i.providerStorage(t.Context(), store); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second", "retained", "local"} {
		if err := store.CreateAuthSession(t.Context(), dexstorage.AuthSession{ID: id, ConnectorID: id}); err != nil {
			t.Fatal(err)
		}
	}
	i.providers.Providers = []config.IdentityProvider{retained}
	configured, err := i.providerStorage(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := store.ListAuthSessions(t.Context())
	if err != nil || len(sessions) != 2 {
		t.Fatalf("remaining sessions = %d, error = %v; want two", len(sessions), err)
	}
	for _, session := range sessions {
		if session.ConnectorID != "retained" && session.ConnectorID != "local" {
			t.Fatal("removed provider retained an authentication session")
		}
	}
	for _, id := range []string{"first", "second"} {
		if _, err := configured.GetConnector(t.Context(), id); !errors.Is(err, dexstorage.ErrNotFound) {
			t.Fatal("removed provider remained enabled")
		}
	}
}

func TestOIDCProviderAdapterKeepsVerificationAndPKCE(t *testing.T) {
	i := newMemoryIssuer(t)
	provider := config.IdentityProvider{ID: "corporate", Name: "Corporate", Type: "oidc", OIDC: &config.OIDCProvider{
		Issuer: "https://id.example.test/tenant", ClientID: "izena", ClientSecretFile: "/provider-secret", ClientSecret: secrets.NewSecret([]byte(uuid.NewString())),
	}}
	prepared, err := i.prepareProvider(provider)
	if err != nil {
		t.Fatal(err)
	}
	var settings dexoidc.Config
	if err := json.Unmarshal(prepared.Config, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.InsecureSkipVerify || settings.InsecureSkipEmailVerified || settings.InsecureEnableGroups || settings.UserIDKey != "" || settings.IssuerAlias != "" || settings.PKCEChallenge != "S256" || settings.RedirectURI != i.IssuerURL()+"/callback" {
		t.Fatal("OIDC adapter bypassed a verification or subject boundary")
	}
}

func TestIdentityLogBoundaryNeverForwardsProviderPayloads(t *testing.T) {
	secret := uuid.NewString()
	var output bytes.Buffer
	logger := identityLogger(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	logger.With("inherited", secret).WithGroup(secret).ErrorContext(context.Background(), secret, "err", errors.New(secret), "password", secret)
	if strings.Contains(output.String(), secret) || !strings.Contains(output.String(), "embedded identity event") {
		t.Fatal("Dex logging boundary exposed an upstream-controlled credential payload")
	}
}
