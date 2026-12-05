package claims

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestIdentityKeysStayOpaqueAndNamespaced(t *testing.T) {
	id := uuid.New()
	valid := Identity{Issuer: "https://izena.example/auth", Provider: "oidc", AccountID: id.String()}
	if !valid.Valid() {
		t.Fatal("external UUID-shaped IDs are valid opaque keys")
	}
	for _, mutate := range []func(*Identity){
		func(i *Identity) { i.Provider = "unknown" },
		func(i *Identity) { i.Issuer += "\x00" },
		func(i *Identity) { i.AccountID = strings.Repeat("x", 2049) },
		func(i *Identity) { i.Provider = "\xff" },
	} {
		invalid := valid
		mutate(&invalid)
		if invalid.Valid() {
			t.Fatal("accepted invalid or cross-provider key")
		}
	}
	valid.Provider, valid.AccountID = "ldap", " opaque/account:用戶 "
	if !valid.Valid() {
		t.Fatal("valid LDAP identity was rejected")
	}
}
