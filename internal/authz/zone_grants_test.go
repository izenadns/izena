package authz

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

func TestPrincipalEnvironmentZoneGrantsExcludeInheritedAndUnrelatedTuples(t *testing.T) {
	production, staging := uuid.New(), uuid.New()
	for _, principal := range []Principal{User(testID("reader")), Group(uuid.New()), ServiceAccount(testID("automation"))} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			adapter := newTestAdapter(t, relationshipActivityFake{principal: false})
			ctx := t.Context()
			target := ZoneTarget{ServerID: uuid.New(), ZoneID: "selected.example."}
			for _, role := range []Relation{RelationAdmin, RelationOperator, RelationViewer} {
				if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", role, production, nil, []ZoneTarget{target}); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOwner, production, nil, nil); err != nil {
				t.Fatal(err)
			}
			if principal.Kind == PrincipalUser {
				inherited := Group(uuid.New())
				if err := adapter.replaceTestGroupMembers(ctx, inherited.ID, activeGroupMembers(principal)); err != nil {
					t.Fatal(err)
				}
				if err := adapter.ChangeEnvironmentGrant(ctx, inherited, "", RelationViewer, production, nil, []ZoneTarget{{ServerID: target.ServerID, ZoneID: "inherited.example."}}); err != nil {
					t.Fatal(err)
				}
			}
			user, err := principal.tupleValue()
			if err != nil {
				t.Fatal(err)
			}
			for _, unrelated := range []struct {
				user        string
				environment uuid.UUID
			}{
				{user, staging},
				{"user:" + uuid.NewString(), production},
			} {
				condition := zonePathContext("grant_", unrelated.environment, target)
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
			grants, err := adapter.ReadEnvironmentGrants(ctx, production, principal)
			if err != nil || len(grants) != 4 || !slices.Contains(grants, Relationship{Principal: principal, Relation: RelationOwner, Resource: Environment(production)}) {
				t.Fatalf("direct grants = %+v, %v; want an environment owner and three zone roles", grants, err)
			}
			for _, role := range []Relation{RelationAdmin, RelationOperator, RelationViewer} {
				if !slices.Contains(grants, Relationship{Principal: principal, Relation: role, Resource: Zone(production, target)}) {
					t.Fatalf("missing exact grant for role %s: %+v", role, grants)
				}
			}
			if _, err := adapter.ReadEnvironmentGrants(ctx, production, Principal{}); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("environment-wide listing did not reject its malformed tuple: %v", err)
			}
			if _, err := adapter.ReadEnvironmentGrants(ctx, staging, principal); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("principal listing did not reject its malformed tuple: %v", err)
			}
		})
	}
}

func TestZoneGrantDeletionDoesNotReadUnrelatedZoneTuples(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	environmentID := uuid.New()
	target := ZoneTarget{ServerID: uuid.New(), ZoneID: "selected.example."}
	principal := User(testID("reader"))
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, environmentID, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	other := ZoneTarget{ServerID: uuid.New(), ZoneID: target.ZoneID}
	condition := zonePathContext("grant_", environmentID, other)
	// This unrelated tuple passes OpenFGA's condition schema but has an
	// inconsistent object digest. It must not participate in target cleanup.
	if _, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
			User: "user:" + uuid.NewString(), Relation: "zone_viewer", Object: "zone:unrelated",
			Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.DeleteResourceGrants(ctx, Zone(environmentID, target)); err != nil {
		t.Fatalf("delete selected zone grants: %v", err)
	}
	role, err := adapter.ResourceRole(ctx, principal, Zone(environmentID, target), RelationViewer)
	if err != nil || role != "" {
		t.Fatalf("selected grant survived cleanup: role=%q error=%v", role, err)
	}

}

func TestZoneGrantDeletionValidatesAllTargetTuplesBeforeMutation(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	environmentID := uuid.New()
	serverID := uuid.New()
	target := ZoneTarget{ServerID: serverID, ZoneID: "selected.example."}
	principal := User(testID("administrator"))
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationAdmin, environmentID, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	resource := Zone(environmentID, target)
	invalid := Zone(environmentID, ZoneTarget{ServerID: uuid.Nil, ZoneID: target.ZoneID})
	if _, err := adapter.DeleteResourceGrants(ctx, resource, invalid); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("invalid registration: error=%v", err)
	}
	condition := zonePathContext("grant_", environmentID, ZoneTarget{ServerID: target.ServerID, ZoneID: "different.example."})
	if _, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
			User: "user:" + uuid.NewString(), Relation: "zone_viewer", Object: zoneObject(environmentID, target),
			Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	_, err := adapter.DeleteResourceGrants(ctx, resource)
	if !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("invalid target tuple: error=%v", err)
	}
	role, err := adapter.ResourceRole(ctx, principal, Zone(environmentID, target), RelationAdmin)
	if err != nil || role != RelationAdmin {
		t.Fatalf("valid grant was removed before snapshot validation: role=%q error=%v", role, err)
	}
}
