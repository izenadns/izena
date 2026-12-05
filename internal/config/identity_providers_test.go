package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestIdentityProviderManifestRejectsUnsafeMechanisms(t *testing.T) {
	for _, manifest := range []string{
		`{"saml":{}}`,
		`{"oidc":{"id":"corporate"}}`,
		`{"oidc":{"issuer":"http://id.example.test","client_id":"izena","client_secret_file":"/secret"}}`,
		`{"oidc":{"issuer":"https://id.example.test","client_id":"izena","client_secret_file":"/secret","scopes":["offline_access"]}}`,
		`{"ldap":{"host":"ldap.example.test:389","insecure_no_ssl":true}}`,
		`{"oidc":[{},{}]}`,
		`{"ldap":[{},{}]}`,
		`{"revision":0}`,
		`{"providers":[]}`,
	} {
		t.Run(manifest, func(t *testing.T) {
			_, err := loadFrom(map[string]string{
				EnvDatabaseURL: "postgres://example.test/izena", EnvPublicURL: "https://izena.example.test",
				EnvEncryptionKeyFile: "/key", "IZENA_IDENTITY_PROVIDERS_FILE": "/providers",
			}, func(path string) ([]byte, error) {
				if path == "/key" {
					return []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), nil
				}
				if path == "/providers" {
					return []byte(manifest), nil
				}
				return []byte(uuid.NewString()), nil
			})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("unsafe provider manifest accepted: %v", err)
			}
		})
	}
}

func TestIdentityProviderManifestLoadsTypedSecretSafeConfiguration(t *testing.T) {
	credential := uuid.NewString()
	manifest := `{
		"oidc":{"issuer":"https://id.example.test/tenant","client_id":"izena","client_secret_file":"/provider-secret","scopes":["profile","email"],"groups_claim":"directory_groups"},
		"ldap":{"host":"ldap.example.test:636","bind_dn":"cn=izena,dc=example,dc=test","bind_password_file":"/provider-secret","user_search":{"base_dn":"ou=people,dc=example,dc=test","id_attr":"entryUUID","email_attr":"mail","name_attr":"cn"},"group_search":{"base_dn":"ou=groups,dc=example,dc=test","name_attr":"cn","user_matchers":[{"user_attr":"DN","group_attr":"member"}]}}
	}`
	files := map[string][]byte{"/key": []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), "/providers": []byte(manifest), "/provider-secret": []byte(credential + "\n")}
	cfg, err := loadFrom(map[string]string{EnvDatabaseURL: "postgres://example.test/izena", EnvPublicURL: "https://izena.example.test", EnvEncryptionKeyFile: "/key", EnvIdentityProvidersFile: "/providers"}, func(path string) ([]byte, error) { return files[path], nil })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IdentityProviders.OIDC == nil || cfg.IdentityProviders.LDAP == nil {
		t.Fatal("provider configuration not loaded")
	}
	oidc, ldap := cfg.IdentityProviders.OIDC, cfg.IdentityProviders.LDAP
	if oidc.GroupsClaim != "directory_groups" || ldap.GroupSearch == nil || len(ldap.GroupSearch.UserMatchers) != 1 || ldap.GroupSearch.UserMatchers[0].GroupAttr != "member" {
		t.Fatal("provider group settings did not load")
	}
	if string(oidc.ClientSecret.Bytes()) != credential || string(ldap.BindPassword.Bytes()) != credential || string(files["/provider-secret"]) != credential+"\n" {
		t.Fatal("secret loading did not preserve ownership or contents")
	}
	for _, value := range []any{cfg, cfg.IdentityProviders, *oidc, *ldap} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{string(encoded), fmt.Sprintf("%v", value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value)} {
			if strings.Contains(text, credential) {
				t.Fatal("provider configuration exposed a credential")
			}
		}
	}
}

func TestExcludedLDAPDoesNotReadItsBindPassword(t *testing.T) {
	settings := map[string]string{EnvAuthMethodOrder: "local", EnvIdentityProvidersFile: "/providers"}
	_, err := loadIdentityProviders(func(key string) (string, bool) {
		value, ok := settings[key]
		return value, ok
	}, func(path string) ([]byte, error) {
		if path != "/providers" {
			t.Fatalf("read a credential for disabled LDAP: %s", path)
		}
		return []byte(`{"ldap":{
			"host":"ldap.example.test:636","bind_dn":"cn=izena,dc=example,dc=test","bind_password_file":"/unmounted",
			"user_search":{"base_dn":"dc=example,dc=test","id_attr":"uid","email_attr":"mail","name_attr":"cn"}
		}}`), nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
}
