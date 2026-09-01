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
		`{"providers":[{"id":"corporate","name":"Corporate","type":"saml"}]}`,
		`{"providers":[{"id":"local","name":"Corporate","type":"oidc"}]}`,
		`{"providers":[{"id":"corporate","name":"Corporate","type":"oidc","oidc":{"issuer":"http://id.example.test","client_id":"izena","client_secret_file":"/secret"}}]}`,
		`{"providers":[{"id":"directory","name":"Directory","type":"ldap","ldap":{"host":"ldap.example.test:389","insecure_no_ssl":true}}]}`,
		`{"revision":0,"providers":[]}`,
		`{"providers":[],"unknown":true}`,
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
	manifest := `{"providers":[
		{"id":"password-change","name":"Corporate","type":"oidc","oidc":{"issuer":"https://id.example.test/tenant","client_id":"izena","client_secret_file":"/provider-secret","scopes":["profile","email"]}},
		{"id":"session-ended","name":"Directory","type":"ldap","ldap":{"host":"ldap.example.test:636","bind_dn":"cn=izena,dc=example,dc=test","bind_password_file":"/provider-secret","user_search":{"base_dn":"ou=people,dc=example,dc=test","id_attr":"entryUUID","email_attr":"mail","name_attr":"cn"}}}
	]}`
	files := map[string][]byte{"/key": []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), "/providers": []byte(manifest), "/provider-secret": []byte(credential + "\n")}
	cfg, err := loadFrom(map[string]string{EnvDatabaseURL: "postgres://example.test/izena", EnvPublicURL: "https://izena.example.test", EnvEncryptionKeyFile: "/key", EnvIdentityProvidersFile: "/providers"}, func(path string) ([]byte, error) { return files[path], nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IdentityProviders.Providers) != 2 {
		t.Fatal("provider configuration not loaded")
	}
	oidc, ldap := cfg.IdentityProviders.Providers[0].OIDC, cfg.IdentityProviders.Providers[1].LDAP
	if string(oidc.ClientSecret.Bytes()) != credential || string(ldap.BindPassword.Bytes()) != credential || string(files["/provider-secret"]) != credential+"\n" {
		t.Fatal("secret loading did not preserve ownership or contents")
	}
	for _, value := range []any{cfg, cfg.IdentityProviders, cfg.IdentityProviders.Providers[0], *oidc, *ldap} {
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

func TestIdentityProviderManifestRejectsMultipleOIDCProviders(t *testing.T) {
	manifest := `{"providers":[
		{"id":"first","name":"First","type":"oidc","oidc":{"issuer":"https://first.example.test","client_id":"izena","client_secret_file":"/secret"}},
		{"id":"second","name":"Second","type":"oidc","oidc":{"issuer":"https://second.example.test","client_id":"izena","client_secret_file":"/secret"}}
	]}`
	_, err := loadIdentityProviders(func(key string) (string, bool) {
		return "/providers", key == EnvIdentityProvidersFile
	}, func(path string) ([]byte, error) {
		if path == "/providers" {
			return []byte(manifest), nil
		}
		return []byte(uuid.NewString()), nil
	}, false)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("multiple OIDC providers = %v, want configuration conflict", err)
	}
}
