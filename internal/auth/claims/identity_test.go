package claims

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestIdentityKeysStayOpaqueAndNamespaced(t *testing.T) {
	id := uuid.New()
	valid := Identity{Issuer: "https://izena.example/auth", ConnectorID: "corporate", ProviderKind: "oidc", AccountID: id.String()}
	if !valid.Valid() {
		t.Fatal("external UUID-shaped IDs are valid opaque keys")
	}
	for _, mutate := range []func(*Identity){
		func(i *Identity) { i.ProviderKind = "local" },
		func(i *Identity) { i.ProviderKind = "unknown" },
		func(i *Identity) { i.ConnectorID = "local" },
		func(i *Identity) { i.Issuer += "\x00" },
		func(i *Identity) { i.AccountID = strings.Repeat("x", 2049) },
		func(i *Identity) { i.ConnectorID = "\xff" },
	} {
		invalid := valid
		mutate(&invalid)
		if invalid.Valid() {
			t.Fatal("accepted invalid or cross-provider key")
		}
	}
	valid.ConnectorID, valid.ProviderKind, valid.AccountID = "directory", "ldap", " opaque/account:用戶 "
	if !valid.Valid() {
		t.Fatal("valid LDAP identity was rejected")
	}
}
