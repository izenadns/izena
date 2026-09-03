package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

func TestRelationshipAdapterZoneScopesAreExactAndListable(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	principal := ServiceAccount("sa-zone")
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationOperator, "environment-1", []ZoneTarget{{ServerID: "server-1", ZoneID: "example.org."}}); err != nil {
		t.Fatalf("EnsureZone() error = %v", err)
	}
	allowed, err := adapter.CheckZone(ctx, principal, RelationOperator, "environment-1", ZoneTarget{ServerID: "server-1", ZoneID: "example.org."})
	if err != nil || !allowed {
		t.Fatalf("CheckZone(same) = (%t, %v), want (true, nil)", allowed, err)
	}
	allowed, err = adapter.CheckZone(ctx, principal, RelationOperator, "environment-1", ZoneTarget{ServerID: "server-1", ZoneID: "other.example."})
	if err != nil || allowed {
		t.Fatalf("CheckZone(other) = (%t, %v), want (false, nil)", allowed, err)
	}
	grants, err := adapter.readDirectZoneRelationships(ctx, "environment-1", "")
	if err != nil {
		t.Fatalf("readDirectZoneRelationships() error = %v", err)
	}
	if len(grants) != 1 || grants[0].ZoneID != "example.org." || grants[0].EnvironmentID != "environment-1" {
		t.Fatalf("readDirectZoneRelationships() = %+v, want one exact zone grant", grants)
	}
	if err := adapter.DeleteZoneGrants(ctx, "example.org.", ServerRegistration{EnvironmentID: "environment-1", ServerID: "server-1"}); err != nil {
		t.Fatalf("DeleteZoneGrants() error = %v", err)
	}
	grants, err = adapter.readDirectZoneRelationships(ctx, "environment-1", "")
	if err != nil {
		t.Fatalf("readDirectZoneRelationships() after cleanup error = %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("readDirectZoneRelationships() after cleanup = %+v, want none", grants)
	}
}

func TestPrincipalZoneGrantCleanupIncludesDetachedEnvironments(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := t.Context()
	principal := User("reader")
	target := ZoneTarget{ServerID: uuid.NewString(), ZoneID: "selected.example."}
	adapter.serverEnvironment = testServerParents{target.ServerID: "production"}.lookup
	for _, environmentID := range []string{"staging", "production"} {
		if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationOperator, environmentID, []ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.EnsureEnvironmentGrant(ctx, User("other"), RelationViewer, "production", []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	err := adapter.DeletePrincipalGrants(ctx, principal)
	if err != nil {
		t.Fatal(err)
	}
	for _, environmentID := range []string{"production", "staging"} {
		user, err := principal.tupleValue()
		if err != nil {
			t.Fatal(err)
		}
		grants, err := adapter.readDirectZoneRelationships(ctx, environmentID, user)
		if err != nil || len(grants) != 0 {
			t.Fatalf("detached grants in %s after cleanup = %+v, %v", environmentID, grants, err)
		}
	}
	environmentGrants, err := adapter.ReadEnvironmentGrants(ctx, "production")
	if err != nil || len(environmentGrants) != 1 || !slices.Equal(environmentGrants[User("other")][RelationViewer], []ZoneTarget{target}) {
		t.Fatalf("environment grants = %+v, %v; want the other principal", environmentGrants, err)
	}
	effective, err := adapter.ListPrincipalScopedGrants(ctx, principal, "")
	if err != nil || len(effective) != 0 {
		t.Fatalf("effective grants = %+v, %v; detached scopes must remain unavailable", effective, err)
	}
}

func TestPrincipalEnvironmentZoneGrantsExcludeInheritedAndUnrelatedTuples(t *testing.T) {
	for _, principal := range []Principal{User("reader"), Group("readers"), ServiceAccount("automation")} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			adapter, cleanup := newTestAdapter(t, relationshipActivityFake{principal: false})
			t.Cleanup(cleanup)
			ctx := t.Context()
			target := ZoneTarget{ServerID: uuid.NewString(), ZoneID: "selected.example."}
			adapter.serverEnvironment = testServerParents{target.ServerID: "production"}.lookup
			for _, role := range []Relation{RelationAdmin, RelationOperator, RelationViewer} {
				if err := adapter.EnsureEnvironmentGrant(ctx, principal, role, "production", []ZoneTarget{target}); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.Ensure(ctx, principal, RelationOwner, Environment("production")); err != nil {
				t.Fatal(err)
			}
			if principal.Kind == PrincipalUser {
				if err := adapter.ReplaceGroupMembers(ctx, "inherited", activeGroupMembers(principal)); err != nil {
					t.Fatal(err)
				}
				if err := adapter.EnsureEnvironmentGrant(ctx, Group("inherited"), RelationViewer, "production", []ZoneTarget{{ServerID: target.ServerID, ZoneID: "inherited.example."}}); err != nil {
					t.Fatal(err)
				}
			}
			user, err := principal.tupleValue()
			if err != nil {
				t.Fatal(err)
			}
			for _, unrelated := range []struct{ user, environment string }{
				{user, "staging"},
				{"user:unrelated", "production"},
			} {
				condition, err := zoneContext(unrelated.environment, target)
				if err != nil {
					t.Fatal(err)
				}
				// A mismatched object digest is invalid for its own scope, but
				// must not prevent administration of this principal/environment.
				if _, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{
					StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID,
					Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
						User: unrelated.user, Relation: "zone_viewer", Object: "zone:unrelated",
						Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
					}}},
				}); err != nil {
					t.Fatal(err)
				}
			}
			grants, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "production")
			owner, exists := grants[RelationOwner]
			if err != nil || len(grants) != 4 || !exists || len(owner) != 0 {
				t.Fatalf("direct grants = %+v, %v; want an environment owner and three zone roles", grants, err)
			}
			for _, role := range []Relation{RelationAdmin, RelationOperator, RelationViewer} {
				if !slices.Equal(grants[role], []ZoneTarget{target}) {
					t.Fatalf("unexpected targets for role %s: %+v", role, grants[role])
				}
			}
			if _, err := adapter.ReadEnvironmentGrants(ctx, "production"); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("environment-wide listing did not reject its malformed tuple: %v", err)
			}
			if _, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "staging"); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("principal listing did not reject its malformed tuple: %v", err)
			}
		})
	}
}

func TestZoneGrantDeletionDoesNotReadUnrelatedZoneTuples(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := t.Context()
	target := ZoneTarget{ServerID: "primary", ZoneID: "selected.example."}
	principal := User("reader")
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationViewer, "production", []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	other := ZoneTarget{ServerID: "secondary", ZoneID: target.ZoneID}
	condition, err := zoneContext("production", other)
	if err != nil {
		t.Fatal(err)
	}
	// This unrelated tuple passes OpenFGA's condition schema but has an
	// inconsistent object digest. It must not participate in target cleanup.
	if _, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
			User: "user:other", Relation: "zone_viewer", Object: "zone:unrelated",
			Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	err = deleteTestZoneGrants(ctx, adapter, "production", target)
	if err != nil {
		t.Fatalf("delete selected zone grants: %v", err)
	}
	allowed, err := adapter.CheckZone(ctx, principal, RelationViewer, "production", target)
	if err != nil || allowed {
		t.Fatalf("selected grant survived cleanup: allowed=%t error=%v", allowed, err)
	}

}

func TestZoneGrantDeletionValidatesAllTargetTuplesBeforeMutation(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := t.Context()
	target := ZoneTarget{ServerID: "primary", ZoneID: "selected.example."}
	principal := User("administrator")
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationAdmin, "production", []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	condition, err := zoneContext("production", ZoneTarget{ServerID: target.ServerID, ZoneID: "different.example."})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
			User: "user:reader", Relation: "zone_viewer", Object: "zone:" + Zone("production", target).ID,
			Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	err = deleteTestZoneGrants(ctx, adapter, "production", target)
	if !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("invalid target tuple: error=%v", err)
	}
	allowed, err := adapter.CheckZone(ctx, principal, RelationAdmin, "production", target)
	if err != nil || !allowed {
		t.Fatalf("valid grant was removed before snapshot validation: allowed=%t error=%v", allowed, err)
	}
}
