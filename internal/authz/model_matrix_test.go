package authz

import (
	"context"
	"testing"
)

func TestAuthorizationModelRoleMatrix(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	parents := useTestServerParents(adapter)
	environmentOne := Environment("environment-1")
	environmentTwo := Environment("environment-2")
	serverOne := Server("server-1")
	serverTwo := Server("server-2")
	parents[serverOne.ID] = environmentOne.ID
	parents[serverTwo.ID] = environmentTwo.ID
	if err := adapter.Ensure(ctx, User("system-admin"), RelationAdmin, System("global")); err != nil {
		t.Fatalf("Ensure(system admin) error = %v", err)
	}
	allowed, err := adapter.Check(ctx, User("system-admin"), RelationAdmin, System("global"))
	if err != nil || !allowed {
		t.Fatalf("system-admin Check() = (%t, %v), want (true, nil)", allowed, err)
	}

	principals := []struct {
		name      string
		principal Principal
		role      Relation
	}{
		{"owner", User("owner-1"), RelationOwner},
		{"admin", User("admin-1"), RelationAdmin},
		{"operator", User("operator-1"), RelationOperator},
		{"viewer", User("viewer-1"), RelationViewer},
		{"service account operator", ServiceAccount("sa-operator"), RelationOperator},
		{"service account viewer", ServiceAccount("sa-viewer"), RelationViewer},
	}
	for _, item := range principals {
		item := item
		t.Run(item.name, func(t *testing.T) {
			if err := adapter.Ensure(ctx, item.principal, item.role, environmentOne); err != nil {
				t.Fatalf("Ensure() error = %v", err)
			}
		})
	}

	wantAllowed := map[string]map[Relation]bool{
		"owner-1":     {RelationOwner: true, RelationAdmin: true, RelationOperator: true, RelationViewer: true},
		"admin-1":     {RelationOwner: false, RelationAdmin: true, RelationOperator: true, RelationViewer: true},
		"operator-1":  {RelationOwner: false, RelationAdmin: false, RelationOperator: true, RelationViewer: true},
		"viewer-1":    {RelationOwner: false, RelationAdmin: false, RelationOperator: false, RelationViewer: true},
		"sa-operator": {RelationOwner: false, RelationAdmin: false, RelationOperator: true, RelationViewer: true},
		"sa-viewer":   {RelationOwner: false, RelationAdmin: false, RelationOperator: false, RelationViewer: true},
	}
	for _, item := range principals {
		item := item
		t.Run(item.name+" permissions", func(t *testing.T) {
			for relation, want := range wantAllowed[item.principal.ID] {
				got, err := adapter.Check(ctx, item.principal, relation, serverOne)
				if err != nil {
					t.Fatalf("Check(%s) error = %v", relation, err)
				}
				if got != want {
					t.Errorf("Check(%s) = %t, want %t", relation, got, want)
				}
			}
			got, err := adapter.Check(ctx, item.principal, RelationViewer, serverTwo)
			if err != nil {
				t.Fatalf("cross-environment Check() error = %v", err)
			}
			if got {
				t.Error("cross-environment Check() = true, want false")
			}
		})
	}
	delete(parents, serverOne.ID)
	if allowed, err := adapter.Check(ctx, User("system-admin"), RelationViewer, serverOne); err != nil || allowed {
		t.Fatalf("detached server Check() = (%t, %v), want (false, nil)", allowed, err)
	}
}
