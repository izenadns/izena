package db_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

func TestStoredCredentialGrantPreservesScope(t *testing.T) {
	env := uuid.New()
	parent := db.ParentRef{Kind: "catalog", ID: uuid.New()}
	for _, grant := range []db.CredentialGrant{
		{EnvironmentID: env, Role: "viewer"},
		{EnvironmentID: env, Role: "viewer", Parent: &parent},
		{EnvironmentID: env, Role: "viewer", Parent: &parent, ItemID: new("opaque/item?one")},
	} {
		raw, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		var got db.CredentialGrant
		if err := json.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(got, grant) {
			t.Fatalf("stored credential changed scope: %+v, %v", got, err)
		}
	}

	base := `{"environment_id":"` + env.String() + `","role":"viewer",`
	ref := `"parent":{"kind":"catalog","id":"` + parent.ID.String() + `"`
	for _, fields := range []string{
		`"unknown":"selected"`,
		`"parent":null`,
		`"parent":{}`,
		`"item_id":"unbound"`,
		ref + `,"unknown":true}`,
		ref + `},"item_id":null`,
		ref + `},"item_id":""`,
	} {
		var grant db.CredentialGrant
		if err := json.Unmarshal([]byte(base+fields+"}"), &grant); err == nil {
			t.Fatalf("accepted malformed grant scope %s", fields)
		}
	}
}
