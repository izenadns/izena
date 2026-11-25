package dex

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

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

func TestLDAPProviderAdapterKeepsTLSAndTheConfiguredIdentityAttributes(t *testing.T) {
	i := newMemoryIssuer(t)
	provider := testLDAPProvider("directory", "Directory")
	var ldap dexldap.Config
	if err := json.Unmarshal(i.nativeConnector(provider).Config, &ldap); err != nil {
		t.Fatal(err)
	}
	if ldap.InsecureNoSSL || ldap.InsecureSkipVerify || ldap.UserSearch.IDAttr != provider.LDAP.UserSearch.IDAttr || len(ldap.UserSearch.Username) != 1 || ldap.UserSearch.Username[0] != provider.LDAP.UserSearch.EmailAttr {
		t.Fatal("LDAP adapter weakened TLS or changed the stable subject mapping")
	}
}

func TestProviderRemovalRevokesOnlyRemovedProviderSessions(t *testing.T) {
	i := newMemoryIssuer(t)
	store, err := i.openStorage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	retained := testLDAPProvider("retained", "Retained")
	i.providers.Providers = []config.IdentityProvider{testLDAPProvider("first", "First"), testLDAPProvider("second", "Second"), retained}
	if _, err := i.providerStorage(t.Context(), store); err != nil {
		t.Fatal(err)
	}
	if stored, err := store.GetConnector(t.Context(), retained.ID); err != nil || stored.Type != retained.Type || string(stored.Config) != "{}" {
		t.Fatal("Dex connector reservation must keep the provider kind without its configuration")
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
	prepared := i.nativeConnector(provider)
	var settings dexoidc.Config
	if err := json.Unmarshal(prepared.Config, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.InsecureSkipVerify || settings.InsecureSkipEmailVerified || settings.PKCEChallenge != "S256" || settings.RedirectURI != i.issuerURL+"/callback" {
		t.Fatal("OIDC adapter bypassed a verification or subject boundary")
	}
}

func TestIdentityLogBoundaryNeverForwardsProviderPayloads(t *testing.T) {
	secret := uuid.NewString()
	var output bytes.Buffer
	logger := identityLogger(slog.New(slog.NewJSONHandler(&output, nil))).With("inherited", secret).WithGroup(secret)
	logger.ErrorContext(t.Context(), secret)
	logger.ErrorContext(t.Context(), "failed to rotate keys", "err", errors.New(secret), "token", secret)
	if logged := output.String(); strings.Count(logged, "\n") != 1 || strings.Contains(logged, secret) ||
		!strings.Contains(logged, `"msg":"failed to rotate keys"`) || !strings.Contains(logged, `"component":"dex"`) {
		t.Fatal("Dex logging did not isolate the signing-key diagnostic from untrusted data")
	}
}
