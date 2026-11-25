package authz

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestAuthorizationModelRoleMatrix(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	server := Server(uuid.New(), testID("server-1"))
	other := Server(uuid.New(), testID("server-2"))
	roles := []Relation{RelationViewer, RelationOperator, RelationAdmin, RelationOwner}
	for _, test := range []struct {
		name      string
		principal Principal
		role      Relation
	}{
		{"owner", User(testID("owner-1")), RelationOwner},
		{"admin", User(testID("admin-1")), RelationAdmin},
		{"operator", User(testID("operator-1")), RelationOperator},
		{"viewer", User(testID("viewer-1")), RelationViewer},
		{"service account operator", ServiceAccount(testID("sa-operator")), RelationOperator},
		{"service account viewer", ServiceAccount(testID("sa-viewer")), RelationViewer},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := adapter.ChangeEnvironmentGrant(ctx, test.principal, "", test.role, server.EnvironmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			for index, relation := range roles {
				want := index <= slices.Index(roles, test.role)
				if got, err := adapter.ResourceRole(ctx, test.principal, server, relation); err != nil || (got == relation) != want {
					t.Errorf("role lookup for %s = %q, %v; want allowed = %t", relation, got, err, want)
				}
			}
			if got, err := adapter.ResourceRole(ctx, test.principal, other, RelationViewer); err != nil || got != "" {
				t.Errorf("cross-environment role = %q, %v; want empty", got, err)
			}
		})
	}
}
