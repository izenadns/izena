package claims

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestIdentityKeysStayOpaqueAndNamespaced(t *testing.T) {
	id := uuid.New()
	valid := Identity{Issuer: "https://izena.example/auth", Subject: "opaque subject", ConnectorID: "corporate", ProviderKind: "oidc", UpstreamID: id.String()}
	if !valid.Valid() {
		t.Fatal("external UUID-shaped IDs are valid opaque keys")
	}
	for _, mutate := range []func(*Identity){
		func(i *Identity) { i.UserID = id },
		func(i *Identity) { i.ConnectorID = "local" },
		func(i *Identity) { i.Subject = "" },
		func(i *Identity) { i.Issuer += "\x00" },
		func(i *Identity) { i.UpstreamID = strings.Repeat("x", 2049) },
		func(i *Identity) { i.ConnectorID = "\xff" },
	} {
		invalid := valid
		mutate(&invalid)
		if invalid.Valid() {
			t.Fatal("accepted invalid or cross-provider key")
		}
	}
	valid.ConnectorID, valid.UserID, valid.UpstreamID = "local", id, ""
	if !valid.Valid() {
		t.Fatal("reserved local UUID mapping rejected")
	}
	valid.UserID = uuid.Nil
	if valid.Valid() {
		t.Fatal("accepted a local identity without a UUID")
	}
}
