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

func testLDAPProvider() *config.LDAPProvider {
	return &config.LDAPProvider{
		Host: "ldap.example.test:636", BindDN: "cn=izena,dc=example,dc=test", BindPasswordFile: "/provider-secret", BindPassword: secrets.NewSecret([]byte(uuid.NewString())),
		UserSearch: config.LDAPUserSearch{BaseDN: "ou=people,dc=example,dc=test", IDAttr: "entryUUID", EmailAttr: "mail", NameAttr: "cn"},
	}
}

func TestLDAPProviderAdapterKeepsTLSAndTheConfiguredIdentityAttributes(t *testing.T) {
	provider := testLDAPProvider()
	var ldap dexldap.Config
	if err := json.Unmarshal(ldapConnector(provider).Config, &ldap); err != nil {
		t.Fatal(err)
	}
	if ldap.InsecureNoSSL || ldap.InsecureSkipVerify || ldap.UserSearch.IDAttr != provider.UserSearch.IDAttr || len(ldap.UserSearch.Username) != 1 || ldap.UserSearch.Username[0] != provider.UserSearch.EmailAttr {
		t.Fatal("LDAP adapter weakened TLS or changed the stable subject mapping")
	}
}

func TestDisabledProviderRevokesOnlyItsSessions(t *testing.T) {
	i := newMemoryIssuer(t)
	store, err := i.openStorage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i.providers.LDAP = testLDAPProvider()
	if _, err := i.providerStorage(t.Context(), store, i.EnabledProviders()); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"ldap", "local"} {
		if err := store.CreateAuthSession(t.Context(), dexstorage.AuthSession{ID: kind, ConnectorID: kind}); err != nil {
			t.Fatal(err)
		}
	}
	i.providers.PasswordMethodOrder = []string{"local"}
	configured, err := i.providerStorage(t.Context(), store, i.EnabledProviders())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configured.GetConnector(t.Context(), "ldap"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("Dex initialized an excluded LDAP connector")
	}
	sessions, err := store.ListAuthSessions(t.Context())
	if err != nil || len(sessions) != 1 || sessions[0].ConnectorID != "local" {
		t.Fatalf("remaining sessions = %d, error = %v; want only local session", len(sessions), err)
	}
}

func TestOIDCProviderAdapterKeepsVerificationAndPKCE(t *testing.T) {
	i := newMemoryIssuer(t)
	provider := &config.OIDCProvider{
		Issuer: "https://id.example.test/tenant", ClientID: "izena", ClientSecretFile: "/provider-secret", ClientSecret: secrets.NewSecret([]byte(uuid.NewString())),
	}
	prepared := i.oidcConnector(provider)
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
