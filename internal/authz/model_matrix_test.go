package authz

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestAuthorizationModelRoleMatrix(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	parent := Parent(uuid.New(), testParent(testID("parent-1")))
	other := Parent(uuid.New(), testParent(testID("parent-2")))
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
			if err := adapter.ChangeEnvironmentGrant(ctx, test.principal, "", test.role, parent.EnvironmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			item := Item(parent.EnvironmentID, ResourceTarget{Parent: parent.Parent, ItemID: "test."})
			if got, err := adapter.ResourceRole(ctx, test.principal, item); err != nil || got != test.role {
				t.Fatalf("effective item role = %q, %v; want %q", got, err, test.role)
			}
			for index, relation := range roles {
				want := index <= slices.Index(roles, test.role)
				if got, err := adapter.ResourceRole(ctx, test.principal, parent, relation); err != nil || (got == relation) != want {
					t.Errorf("role lookup for %s = %q, %v; want allowed = %t", relation, got, err, want)
				}
			}
			if got, err := adapter.ResourceRole(ctx, test.principal, other, RelationViewer); err != nil || got != "" {
				t.Errorf("cross-environment role = %q, %v; want empty", got, err)
			}
		})
	}
}
