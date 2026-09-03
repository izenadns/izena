package authz

import (
	"context"
	"errors"
	"testing"
)

func TestRelationshipAdapterEnsuresChecksAndDeletesIdempotently(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	principal := User("user-1")
	resource := Environment("environment-1")

	allowed, err := adapter.Check(ctx, principal, RelationViewer, resource)
	if err != nil {
		t.Fatalf("Check() before Ensure error = %v", err)
	}
	if allowed {
		t.Fatal("Check() before Ensure = true, want false")
	}
	for range 2 {
		if err := adapter.Ensure(ctx, principal, RelationViewer, resource); err != nil {
			t.Fatalf("Ensure() error = %v", err)
		}
	}
	allowed, err = adapter.Check(ctx, principal, RelationViewer, resource)
	if err != nil || !allowed {
		t.Fatalf("Check() after Ensure = (%t, %v), want (true, nil)", allowed, err)
	}
	for range 2 {
		if err := adapter.Delete(ctx, principal, RelationViewer, resource); err != nil {
			t.Fatalf("Delete() error = %v", err)
		}
	}
	allowed, err = adapter.Check(ctx, principal, RelationViewer, resource)
	if err != nil || allowed {
		t.Fatalf("Check() after Delete = (%t, %v), want (false, nil)", allowed, err)
	}
}

func TestRelationshipAdapterReplacesEnvironmentRoleAtomically(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	principal := ServiceAccount("sa-1")
	resource := Environment("environment-1")
	if err := adapter.Ensure(ctx, principal, RelationViewer, resource); err != nil {
		t.Fatalf("Ensure(viewer) error = %v", err)
	}
	if err := adapter.ReplaceGrant(ctx, principal, RelationViewer, RelationOperator, resource.ID, nil, nil); err != nil {
		t.Fatalf("ReplaceGrant() error = %v", err)
	}
	memberships, err := readTestMemberships(ctx, adapter, principal)
	if err != nil {
		t.Fatalf("readTestMemberships() error = %v", err)
	}
	if len(memberships) != 1 || memberships[0].Relation != RelationOperator {
		t.Fatalf("memberships after ReplaceGrant() = %+v, want one operator tuple", memberships)
	}
}

func TestRelationshipAdapterReplacesHumanEnvironmentRoles(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	principal := User("user-1")
	resource := Environment("environment-1")
	if err := adapter.Ensure(ctx, principal, RelationOwner, resource); err != nil {
		t.Fatalf("Ensure(owner) error = %v", err)
	}
	if err := adapter.ReplaceGrant(ctx, principal, RelationOwner, RelationAdmin, resource.ID, nil, nil); err != nil {
		t.Fatalf("Replace(owner -> admin) error = %v", err)
	}
	memberships, err := readTestMemberships(ctx, adapter, principal)
	if err != nil {
		t.Fatalf("readTestMemberships() error = %v", err)
	}
	if len(memberships) != 1 || memberships[0].Relation != RelationAdmin {
		t.Fatalf("memberships after ReplaceGrant() = %+v, want one admin tuple", memberships)
	}
	if err := adapter.ReplaceGrant(ctx, ServiceAccount("sa-1"), RelationViewer, RelationAdmin, resource.ID, nil, nil); err != nil {
		t.Fatalf("ReplaceGrant(service account -> admin) error = %v, want nil", err)
	}
}

func TestRelationshipAdapterRejectsUnsupportedRelationships(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	tests := []struct {
		name      string
		principal Principal
		relation  Relation
		resource  Resource
		want      error
	}{
		{"empty principal", Principal{}, RelationViewer, Environment("environment-1"), ErrInvalidPrincipal},
		{"principal with whitespace", User("user 1"), RelationViewer, Environment("environment-1"), ErrInvalidPrincipal},
		{"zone object", User("user-1"), RelationViewer, Resource{Kind: ResourceKind("zone"), ID: "zone-1"}, ErrInvalidResource},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := adapter.Check(context.Background(), test.principal, test.relation, test.resource)
			if !errors.Is(err, test.want) {
				t.Fatalf("Check() error = %v, want %v", err, test.want)
			}
		})
	}
	for _, relation := range []Relation{RelationOwner, RelationAdmin, RelationOperator, RelationViewer} {
		if err := adapter.Ensure(context.Background(), User("user-1"), relation, Server("server-1")); !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("Ensure() with direct server %s relation error = %v, want ErrInvalidRelation", relation, err)
		}
		if err := adapter.Delete(context.Background(), User("user-1"), relation, Server("server-1")); !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("Delete() with direct server %s relation error = %v, want ErrInvalidRelation", relation, err)
		}
	}
	zone := Zone("environment-1", ZoneTarget{ServerID: "server-1", ZoneID: "example.org."})
	for _, relation := range []Relation{RelationOwner, RelationAdmin, RelationOperator, RelationViewer, "zone_admin", "zone_operator", "zone_viewer"} {
		t.Run("generic zone "+string(relation), func(t *testing.T) {
			if err := adapter.Ensure(t.Context(), User("user-1"), relation, zone); !errors.Is(err, ErrInvalidRelation) {
				t.Errorf("Ensure() with generic zone %s relation error = %v, want ErrInvalidRelation", relation, err)
			}
			if err := adapter.Delete(t.Context(), User("user-1"), relation, zone); !errors.Is(err, ErrInvalidRelation) {
				t.Errorf("Delete() with generic zone %s relation error = %v, want ErrInvalidRelation", relation, err)
			}
		})
	}
	for _, test := range []struct {
		name      string
		principal Principal
		relation  Relation
		resource  Resource
	}{
		{name: "service account environment owner", principal: ServiceAccount("sa-1"), relation: RelationOwner, resource: Environment("environment-1")},
		{name: "service account environment admin", principal: ServiceAccount("sa-1"), relation: RelationAdmin, resource: Environment("environment-1")},
		{name: "service account system admin", principal: ServiceAccount("sa-1"), relation: RelationAdmin, resource: System("global")},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := adapter.Ensure(context.Background(), test.principal, test.relation, test.resource)
			if test.principal.Kind == PrincipalServiceAccount {
				if err != nil {
					t.Fatalf("Ensure() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidPrincipal) {
				t.Fatalf("Ensure() error = %v, want ErrInvalidPrincipal", err)
			}
		})
	}
}

func TestRelationshipAdapterFailsClosedOnCanceledContext(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	allowed, err := adapter.Check(ctx, User("user-1"), RelationViewer, Environment("environment-1"))
	if allowed {
		t.Fatal("Check() with canceled context = true, want false")
	}
	if !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Check() error = %v, want store + context cancellation", err)
	}
}
