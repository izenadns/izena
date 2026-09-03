package authz

import (
	"context"
	"errors"
	"strings"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSelectedZoneGrantIsBoundToOneServer(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := context.Background()
	parents := useTestServerParents(adapter)
	actor := User("zone-reader")
	selected := ZoneTarget{ServerID: "server-a", ZoneID: "opaque/zone?same"}
	other := ZoneTarget{ServerID: "server-b", ZoneID: selected.ZoneID}
	if Zone("environment", selected) == Zone("environment", other) {
		t.Fatal("equal zone IDs on separate servers share an authorization object")
	}
	parents[selected.ServerID] = "environment"
	if err := adapter.EnsureEnvironmentGrant(ctx, actor, RelationOperator, "environment", []ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		target ZoneTarget
		allow  bool
	}{{selected, true}, {other, false}} {
		allowed, err := adapter.CheckZone(ctx, actor, RelationOperator, "environment", check.target)
		if err != nil || allowed != check.allow {
			t.Fatalf("server %s: allowed=%t error=%v, want %t", check.target.ServerID, allowed, err, check.allow)
		}
	}
	grants, err := adapter.ListPrincipalScopedGrants(ctx, actor, "environment")
	if err != nil || len(grants) != 1 || grants[0].ServerID != selected.ServerID || grants[0].ZoneID != selected.ZoneID {
		t.Fatalf("grant discovery lost server identity: %+v, %v", grants, err)
	}
	if err := deleteTestZoneGrants(ctx, adapter, "environment", other); err != nil {
		t.Fatal(err)
	}
	allowed, err := adapter.CheckZone(ctx, actor, RelationOperator, "environment", selected)
	if err != nil || !allowed {
		t.Fatalf("deleting another server's grants changed selected access: %t, %v", allowed, err)
	}
}

func TestZoneGrantsRejectUnknownOrServerlessScopes(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := t.Context()
	selected := ZoneTarget{ServerID: "server-a", ZoneID: "opaque/zone?same"}
	object, err := Zone("environment", selected).tupleValue()
	if err != nil {
		t.Fatal(err)
	}
	condition, err := structpb.NewStruct(map[string]any{"grant_environment": "environment", "grant_zone": selected.ZoneID})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zone_scope", "unknown_scope"} {
		key := &openfgav1.TupleKey{User: "user:scoped", Relation: "zone_operator", Object: object, Condition: &openfgav1.RelationshipCondition{Name: name, Context: condition}}
		_, err := adapter.server.Write(ctx, &openfgav1.WriteRequest{StoreId: adapter.storeID, AuthorizationModelId: adapter.modelID, Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{key}}})
		if err == nil {
			t.Fatalf("policy accepted unsupported condition %q", name)
		}
		if _, err := adapter.zoneRelationshipFromTuple(&openfgav1.Tuple{Key: key}, "environment"); !errors.Is(err, ErrAuthorizationStore) {
			t.Fatalf("adapter did not reject unsupported condition %q: %v", name, err)
		}
	}
	if err := adapter.Ensure(ctx, User("environment-reader"), RelationViewer, Environment("environment")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureEnvironmentGrant(ctx, User("scoped"), RelationOperator, "environment", []ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		target ZoneTarget
		scoped bool
	}{{selected, true}, {ZoneTarget{ServerID: "server-b", ZoneID: selected.ZoneID}, false}} {
		allowed, err := adapter.CheckZone(ctx, User("scoped"), RelationViewer, "environment", test.target)
		if err != nil || allowed != test.scoped {
			t.Fatalf("exact-server authorization: allowed=%t error=%v", allowed, err)
		}
		allowed, err = adapter.CheckZone(ctx, User("environment-reader"), RelationViewer, "environment", test.target)
		if err != nil || !allowed {
			t.Fatalf("environment grant lost: allowed=%t error=%v", allowed, err)
		}
	}
}

func TestZoneGrantBatchKeepsSameZoneOnTwoServersDistinct(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := context.Background()
	principal := Group("dns-operators")
	zoneID := strings.Repeat("界", 255)
	targets := []ZoneTarget{{ServerID: "server-a", ZoneID: zoneID}, {ServerID: "server-b", ZoneID: zoneID}}
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationOperator, "environment", targets); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGrant(ctx, principal, RelationOperator, RelationOperator, "environment", targets, targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err := adapter.readDirectZoneRelationships(ctx, "environment", "")
	if err != nil || len(grants) != 1 || grants[0].ServerID != "server-b" || grants[0].Relation != RelationOperator {
		t.Fatalf("replacement did not retain the overlapping grant: %+v, %v", grants, err)
	}
	if err := adapter.ReplaceGrant(ctx, principal, RelationOperator, RelationViewer, "environment", targets[1:], targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectZoneRelationships(ctx, "environment", "")
	if err != nil || len(grants) != 1 || grants[0].ServerID != "server-b" || grants[0].Relation != RelationViewer {
		t.Fatalf("replace affected incorrect targets: %+v, %v", grants, err)
	}
	if err := adapter.DeleteEnvironmentGrant(ctx, principal, RelationViewer, "environment", targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectZoneRelationships(ctx, "environment", "")
	if err != nil || len(grants) != 0 {
		t.Fatalf("delete failed: %+v, %v", grants, err)
	}
}

func TestZoneGrantBatchDeletionRejectsInvalidScopes(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(cleanup)
	ctx := t.Context()
	principal := User("zone-reader")
	selected := ZoneTarget{ServerID: "server-a", ZoneID: "selected.example."}
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationViewer, "environment", []ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, environment string
		targets           []ZoneTarget
	}{
		{"environment", "", []ZoneTarget{selected}},
		{"server", "environment", []ZoneTarget{selected, {ServerID: "invalid:server", ZoneID: selected.ZoneID}}},
		{"zone", "environment", []ZoneTarget{selected, {ServerID: selected.ServerID, ZoneID: string([]byte{0xff})}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := adapter.DeleteEnvironmentGrant(ctx, principal, RelationViewer, test.environment, test.targets); !errors.Is(err, ErrInvalidResource) {
				t.Fatalf("invalid scope error = %v, want ErrInvalidResource", err)
			}
			grants, err := adapter.readDirectZoneRelationships(ctx, "environment", "")
			if err != nil || len(grants) != 1 || grants[0].ServerID != selected.ServerID || grants[0].ZoneID != selected.ZoneID {
				t.Fatalf("rejected deletion changed the valid grant: %+v, %v", grants, err)
			}
		})
	}
}

func TestGrantScopeReplacementPreservesOtherRolesAndRejectsSelectedOwners(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "all to selected"
		if selected {
			name = "selected to all"
		}
		t.Run(name, func(t *testing.T) {
			adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(cleanup)
			ctx := t.Context()
			principal := User("dns-administrator")
			target := ZoneTarget{ServerID: "primary", ZoneID: "selected.example."}
			outside := ZoneTarget{ServerID: "primary", ZoneID: "other.example."}
			if err := adapter.Ensure(ctx, principal, RelationViewer, Environment("production")); err != nil {
				t.Fatal(err)
			}
			var previous, next []ZoneTarget
			if selected {
				previous = []ZoneTarget{target}
				if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationAdmin, "production", previous); err != nil {
					t.Fatal(err)
				}
			} else {
				next = []ZoneTarget{target}
				if err := adapter.Ensure(ctx, principal, RelationAdmin, Environment("production")); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ReplaceGrant(ctx, principal, RelationAdmin, RelationOwner, "production", previous, []ZoneTarget{target}); !errors.Is(err, ErrInvalidRelation) {
				t.Fatalf("selected-zone owner error = %v, want invalid relation", err)
			}
			for _, check := range []struct {
				target ZoneTarget
				allow  bool
			}{{target, true}, {outside, !selected}} {
				allowed, err := adapter.CheckZone(ctx, principal, RelationAdmin, "production", check.target)
				if err != nil || allowed != check.allow {
					t.Fatalf("rejected replacement changed original admin access: %t, %v, want %t", allowed, err, check.allow)
				}
			}
			if err := adapter.ReplaceGrant(ctx, principal, RelationAdmin, RelationOperator, "production", previous, next); err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				target ZoneTarget
				allow  bool
			}{{target, true}, {outside, selected}} {
				allowed, err := adapter.CheckZone(ctx, principal, RelationOperator, "production", check.target)
				if err != nil || allowed != check.allow {
					t.Fatalf("replacement operator access: %t, %v, want %t", allowed, err, check.allow)
				}
				allowed, err = adapter.CheckZone(ctx, principal, RelationAdmin, "production", check.target)
				if err != nil || allowed {
					t.Fatalf("old admin role survived replacement: %t, %v", allowed, err)
				}
			}
			memberships, err := readTestMemberships(ctx, adapter, principal)
			if err != nil {
				t.Fatal(err)
			}
			viewerRetained := false
			for _, membership := range memberships {
				viewerRetained = viewerRetained || membership.Resource == Environment("production") && membership.Relation == RelationViewer
			}
			if !viewerRetained {
				t.Fatal("scope replacement removed the unrelated viewer role")
			}
		})
	}
}

func TestZoneTargetCharacterBounds(t *testing.T) {
	for _, test := range []struct {
		name, zoneID string
		valid        bool
	}{
		{"at limit", strings.Repeat("界", 255), true},
		{"over limit", strings.Repeat("界", 256), false},
		{"invalid utf8", string([]byte{0xff}), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := (ZoneTarget{ServerID: "server", ZoneID: test.zoneID}).Valid(); got != test.valid {
				t.Fatalf("valid = %t, want %t", got, test.valid)
			}
		})
	}
}
