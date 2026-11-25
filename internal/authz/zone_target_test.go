package authz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSelectedZoneGrantIsBoundToOneServer(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	actor := User(testID("zone-reader"))
	environmentID := uuid.New()
	selected := ZoneTarget{ServerID: uuid.New(), ZoneID: "opaque/zone?same"}
	other := ZoneTarget{ServerID: uuid.New(), ZoneID: selected.ZoneID}
	if Zone(environmentID, selected) == Zone(environmentID, other) {
		t.Fatal("equal zone IDs on separate servers share an authorization object")
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, actor, "", RelationOperator, environmentID, nil, []ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		target ZoneTarget
		allow  bool
	}{{selected, true}, {other, false}} {
		role, err := adapter.ResourceRole(ctx, actor, Zone(environmentID, check.target), RelationOperator)
		if err != nil || (role == RelationOperator) != check.allow {
			t.Fatalf("server %s: role=%q error=%v; want operator = %t", check.target.ServerID, role, err, check.allow)
		}
	}
	grants, err := adapter.ListEnvironmentPaths(ctx, actor, environmentID)
	if err != nil || len(grants) != 1 || grants[Zone(environmentID, selected)] != RelationOperator {
		t.Fatalf("grant discovery lost server identity: %+v, %v", grants, err)
	}
	if _, err := adapter.DeleteResourceGrants(ctx, Zone(environmentID, other)); err != nil {
		t.Fatal(err)
	}
	role, err := adapter.ResourceRole(ctx, actor, Zone(environmentID, selected), RelationOperator)
	if err != nil || role != RelationOperator {
		t.Fatalf("deleting another server's grants changed selected access: %q, %v", role, err)
	}
}

func TestZoneGrantsRejectMalformedStoredScopes(t *testing.T) {
	environmentID := uuid.New()
	selected := ZoneTarget{ServerID: testID("server-a"), ZoneID: "opaque/zone?same"}
	for _, name := range []string{"unknown condition", "missing server", "malformed server"} {
		t.Run(name, func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			principal := User(uuid.New())
			condition := zonePathContext("grant_", environmentID, selected)
			conditionName := "server_zone_scope"
			switch name {
			case "unknown condition":
				conditionName = "unknown_scope"
			case "missing server":
				delete(condition.Fields, "grant_server")
			case "malformed server":
				condition.Fields["grant_server"] = structpb.NewStringValue("invalid:server")
			}
			key := &openfgav1.TupleKey{User: "user:" + principal.ID.String(), Relation: "zone_operator", Object: zoneObject(environmentID, selected), Condition: &openfgav1.RelationshipCondition{Name: conditionName, Context: condition}}
			if err := adapter.datastore.Write(t.Context(), adapter.storeID, nil, []*openfgav1.TupleKey{key}); err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.ReadEnvironmentGrants(t.Context(), environmentID, principal); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("adapter did not reject malformed scope: %v", err)
			}
		})
	}
}

func TestZoneGrantBatchKeepsSameZoneOnTwoServersDistinct(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	principal := Group(uuid.New())
	zoneID := strings.Repeat("界", 255)
	targets := []ZoneTarget{{ServerID: testID("server-a"), ZoneID: zoneID}, {ServerID: testID("server-b"), ZoneID: zoneID}}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOperator, environmentID, nil, targets); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationOperator, environmentID, []ZoneTarget{targets[0], targets[0]}, targets[:1]); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("duplicate targets masked by overlapping replacement: %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationOperator, environmentID, targets, targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err := adapter.readDirectZoneRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 1 || grants[0].Resource != Zone(environmentID, targets[1]) || grants[0].Relation != RelationOperator {
		t.Fatalf("replacement did not retain the overlapping grant: %+v, %v", grants, err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationViewer, environmentID, targets[1:], targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectZoneRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 1 || grants[0].Resource != Zone(environmentID, targets[1]) || grants[0].Relation != RelationViewer {
		t.Fatalf("replace affected incorrect targets: %+v, %v", grants, err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationViewer, "", environmentID, targets[1:], nil); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectZoneRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 0 {
		t.Fatalf("delete failed: %+v, %v", grants, err)
	}
}

func TestZoneGrantBatchDeletionRejectsInvalidScopes(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	principal := User(testID("zone-reader"))
	selected := ZoneTarget{ServerID: testID("server-a"), ZoneID: "selected.example."}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, environmentID, nil, []ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		environment uuid.UUID
		targets     []ZoneTarget
	}{
		{"environment", uuid.Nil, []ZoneTarget{selected}},
		{"server", environmentID, []ZoneTarget{selected, {ServerID: uuid.Nil, ZoneID: selected.ZoneID}}},
		{"zone", environmentID, []ZoneTarget{selected, {ServerID: selected.ServerID, ZoneID: string([]byte{0xff})}}},
		{"duplicate", environmentID, []ZoneTarget{selected, selected}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationViewer, "", test.environment, test.targets, nil); !errors.Is(err, ErrInvalidResource) {
				t.Fatalf("invalid scope error = %v, want ErrInvalidResource", err)
			}
			grants, err := adapter.readDirectZoneRelationships(ctx, environmentID, "")
			if err != nil || len(grants) != 1 || grants[0].Resource != Zone(environmentID, selected) {
				t.Fatalf("rejected deletion changed the valid grant: %+v, %v", grants, err)
			}
		})
	}
}

func TestGrantScopeReplacementPreservesOtherRolesAndRejectsSelectedOwners(t *testing.T) {
	environmentID := uuid.New()
	for _, selected := range []bool{false, true} {
		name := "all to selected"
		if selected {
			name = "selected to all"
		}
		t.Run(name, func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			ctx := t.Context()
			principal := User(testID("dns-administrator"))
			target := ZoneTarget{ServerID: testID("primary"), ZoneID: "selected.example."}
			outside := ZoneTarget{ServerID: testID("primary"), ZoneID: "other.example."}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, environmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			var previous, next []ZoneTarget
			if selected {
				previous = []ZoneTarget{target}
				if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationAdmin, environmentID, nil, previous); err != nil {
					t.Fatal(err)
				}
			} else {
				next = []ZoneTarget{target}
				if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationAdmin, environmentID, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationAdmin, RelationOwner, environmentID, previous, []ZoneTarget{target}); !errors.Is(err, ErrInvalidRelation) {
				t.Fatalf("selected-zone owner error = %v, want invalid relation", err)
			}
			for _, check := range []struct {
				target ZoneTarget
				allow  bool
			}{{target, true}, {outside, !selected}} {
				role, err := adapter.ResourceRole(ctx, principal, Zone(environmentID, check.target), RelationAdmin)
				if err != nil || (role == RelationAdmin) != check.allow {
					t.Fatalf("rejected replacement changed original admin access: %q, %v; want admin = %t", role, err, check.allow)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationAdmin, RelationOperator, environmentID, previous, next); err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				target ZoneTarget
				allow  bool
			}{{target, true}, {outside, selected}} {
				role, err := adapter.ResourceRole(ctx, principal, Zone(environmentID, check.target), RelationOperator)
				if err != nil || (role == RelationOperator) != check.allow {
					t.Fatalf("replacement operator access: %q, %v; want operator = %t", role, err, check.allow)
				}
				role, err = adapter.ResourceRole(ctx, principal, Zone(environmentID, check.target), RelationAdmin)
				if err != nil || role != "" {
					t.Fatalf("old admin role survived replacement: %q, %v", role, err)
				}
			}
			grants, err := adapter.ReadEnvironmentGrants(ctx, environmentID, principal)
			viewer := Relationship{Principal: principal, Relation: RelationViewer, Resource: Environment(environmentID)}
			if err != nil || !slices.Contains(grants, viewer) {
				t.Fatalf("scope replacement lost the unrelated viewer grant: %v, %v", grants, err)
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
			if got := (ZoneTarget{ServerID: testID("server"), ZoneID: test.zoneID}).Valid(); got != test.valid {
				t.Fatalf("valid = %t, want %t", got, test.valid)
			}
		})
	}
}
