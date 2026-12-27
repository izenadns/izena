package authz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/db"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSelectedItemGrantIsBoundToOneParent(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	actor := User(testID("item-reader"))
	environmentID := uuid.New()
	selected := ResourceTarget{Parent: testParent(uuid.New()), ItemID: "opaque/item?same"}
	other := ResourceTarget{Parent: testParent(uuid.New()), ItemID: selected.ItemID}
	peer := selected
	peer.Parent.Kind = "catalog.other"
	if Item(environmentID, selected) == Item(environmentID, other) {
		t.Fatal("equal item IDs on separate parents share an authorization object")
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, actor, "", RelationOperator, environmentID, nil, []ResourceTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		target ResourceTarget
		allow  bool
	}{{selected, true}, {other, false}, {peer, false}} {
		role, err := adapter.ResourceRole(ctx, actor, Item(environmentID, check.target), RelationOperator)
		if err != nil || (role == RelationOperator) != check.allow {
			t.Fatalf("parent %+v: role=%q error=%v; want operator = %t", check.target.Parent, role, err, check.allow)
		}
	}
	if _, err := adapter.DeleteResourceGrants(ctx, Item(environmentID, other)); err != nil {
		t.Fatal(err)
	}
	if role, err := adapter.ResourceRole(ctx, actor, Item(environmentID, selected), RelationOperator); err != nil || role != RelationOperator {
		t.Fatalf("removing a sibling changed the selected grant: %q, %v", role, err)
	}
	grants, err := adapter.ListEnvironmentPaths(ctx, actor, environmentID)
	if err != nil || len(grants) != 1 || grants[Item(environmentID, selected)] != RelationOperator {
		t.Fatalf("grant discovery lost parent identity: %+v, %v", grants, err)
	}
	group := Group(uuid.New())
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(actor)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, group, "", RelationAdmin, environmentID, nil, []ResourceTarget{peer}); err != nil {
		t.Fatal(err)
	}
	token := actor
	token.CredentialID = uuid.New()
	limit := testCredentialGrant(environmentID, selected.Parent.ID, selected.ItemID, RelationViewer)
	admitted := admitTestCredential(t, ctx, token, []db.CredentialGrant{limit})
	ceilings := CredentialCeilings(admitted, token, environmentID)
	if len(ceilings) != 1 || len(ceilings[selected.Parent]) != 1 || len(CredentialCeilings(admitted, actor, environmentID)) != 0 || len(CredentialCeilings(admitted, token, uuid.New())) != 0 {
		t.Fatal("credential ceilings did not match the admitted actor, environment and parent")
	}
	paths, err := adapter.ListEnvironmentPaths(admitted, token, environmentID)
	if err != nil || len(paths) != 1 || paths[Item(environmentID, selected)] != RelationViewer {
		t.Fatalf("credential leaked a different namespace: %v, %v", paths, err)
	}
	for _, excluded := range []Resource{Item(uuid.New(), selected), Item(environmentID, peer), Parent(environmentID, selected.Parent), Environment(environmentID)} {
		if role, err := adapter.ResourceRole(admitted, token, excluded); err != nil || role != "" {
			t.Fatalf("credential exceeded exact scope on %+v: %s %v", excluded, role, err)
		}
	}
	if removed, err := adapter.DeleteResourceGrants(ctx, Parent(environmentID, peer.Parent)); err != nil || !removed {
		t.Fatalf("delete peer: removed=%t, %v", removed, err)
	}
	if role, err := adapter.ResourceRole(ctx, actor, Item(environmentID, peer)); err != nil || role != "" {
		t.Fatalf("peer role survived removal: %s %v", role, err)
	}
	role, err := adapter.ResourceRole(ctx, actor, Item(environmentID, selected), RelationOperator)
	if err != nil || role != RelationOperator {
		t.Fatalf("deleting another parent's grants changed selected access: %q, %v", role, err)
	}
}

func TestItemGrantsRejectMalformedStoredScopes(t *testing.T) {
	environmentID := uuid.New()
	selected := ResourceTarget{Parent: testParent(testID("parent-a")), ItemID: "opaque/item?same"}
	for _, name := range []string{"unknown condition", "missing kind", "missing parent", "malformed parent"} {
		t.Run(name, func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			principal := User(uuid.New())
			condition := itemPathContext("grant_", environmentID, selected)
			conditionName := "resource_scope"
			switch name {
			case "unknown condition":
				conditionName = "unknown_scope"
			case "missing kind":
				delete(condition.Fields, "grant_kind")
			case "missing parent":
				delete(condition.Fields, "grant_parent")
			case "malformed parent":
				condition.Fields["grant_parent"] = structpb.NewStringValue("invalid:parent")
			}
			key := &openfgav1.TupleKey{User: "user:" + principal.ID.String(), Relation: "item_operator", Object: itemObject(environmentID, selected), Condition: &openfgav1.RelationshipCondition{Name: conditionName, Context: condition}}
			if err := adapter.datastore.Write(t.Context(), adapter.storeID, nil, []*openfgav1.TupleKey{key}); err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.ReadEnvironmentGrants(t.Context(), environmentID, principal); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("adapter did not reject malformed scope: %v", err)
			}
		})
	}
}

func TestItemGrantBatchKeepsSameItemOnTwoParentsDistinct(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	principal := Group(uuid.New())
	itemID := strings.Repeat("界", 255)
	targets := []ResourceTarget{{Parent: testParent(testID("parent-a")), ItemID: itemID}, {Parent: testParent(testID("parent-b")), ItemID: itemID}}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOperator, environmentID, nil, targets); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationOperator, environmentID, []ResourceTarget{targets[0], targets[0]}, targets[:1]); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("duplicate targets masked by overlapping replacement: %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationOperator, environmentID, targets, targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err := adapter.readDirectItemRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 1 || grants[0].Resource != Item(environmentID, targets[1]) || grants[0].Relation != RelationOperator {
		t.Fatalf("replacement did not retain the overlapping grant: %+v, %v", grants, err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationOperator, RelationViewer, environmentID, targets[1:], targets[1:]); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectItemRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 1 || grants[0].Resource != Item(environmentID, targets[1]) || grants[0].Relation != RelationViewer {
		t.Fatalf("replace affected incorrect targets: %+v, %v", grants, err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationViewer, "", environmentID, targets[1:], nil); err != nil {
		t.Fatal(err)
	}
	grants, err = adapter.readDirectItemRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != 0 {
		t.Fatalf("delete failed: %+v, %v", grants, err)
	}
}

func TestItemGrantBatchDeletionRejectsInvalidScopes(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	principal := User(testID("item-reader"))
	selected := ResourceTarget{Parent: testParent(testID("parent-a")), ItemID: "selected/item"}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, environmentID, nil, []ResourceTarget{selected}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		environment uuid.UUID
		targets     []ResourceTarget
	}{
		{"environment", uuid.Nil, []ResourceTarget{selected}},
		{"parent", environmentID, []ResourceTarget{selected, {Parent: testParent(uuid.Nil), ItemID: selected.ItemID}}},
		{"item", environmentID, []ResourceTarget{selected, {Parent: selected.Parent, ItemID: string([]byte{0xff})}}},
		{"duplicate", environmentID, []ResourceTarget{selected, selected}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationViewer, "", test.environment, test.targets, nil); !errors.Is(err, ErrInvalidResource) {
				t.Fatalf("invalid scope error = %v, want ErrInvalidResource", err)
			}
			grants, err := adapter.readDirectItemRelationships(ctx, environmentID, "")
			if err != nil || len(grants) != 1 || grants[0].Resource != Item(environmentID, selected) {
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
			principal := User(testID("environment-administrator"))
			target := ResourceTarget{Parent: testParent(testID("primary")), ItemID: "selected/item"}
			outside := ResourceTarget{Parent: testParent(testID("primary")), ItemID: "other/item"}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, environmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			var previous, next []ResourceTarget
			if selected {
				previous = []ResourceTarget{target}
				if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationAdmin, environmentID, nil, previous); err != nil {
					t.Fatal(err)
				}
			} else {
				next = []ResourceTarget{target}
				if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationAdmin, environmentID, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationAdmin, RelationOwner, environmentID, previous, []ResourceTarget{target}); !errors.Is(err, ErrInvalidRelation) {
				t.Fatalf("selected-item owner error = %v, want invalid relation", err)
			}
			for _, check := range []struct {
				target ResourceTarget
				allow  bool
			}{{target, true}, {outside, !selected}} {
				role, err := adapter.ResourceRole(ctx, principal, Item(environmentID, check.target), RelationAdmin)
				if err != nil || (role == RelationAdmin) != check.allow {
					t.Fatalf("rejected replacement changed original admin access: %q, %v; want admin = %t", role, err, check.allow)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationAdmin, RelationOperator, environmentID, previous, next); err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				target ResourceTarget
				allow  bool
			}{{target, true}, {outside, selected}} {
				role, err := adapter.ResourceRole(ctx, principal, Item(environmentID, check.target), RelationOperator)
				if err != nil || (role == RelationOperator) != check.allow {
					t.Fatalf("replacement operator access: %q, %v; want operator = %t", role, err, check.allow)
				}
				role, err = adapter.ResourceRole(ctx, principal, Item(environmentID, check.target), RelationAdmin)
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

func TestResourceTargetCharacterBounds(t *testing.T) {
	for _, test := range []struct {
		name, itemID string
		valid        bool
	}{
		{"at limit", strings.Repeat("界", 255), true},
		{"over limit", strings.Repeat("界", 256), false},
		{"invalid utf8", string([]byte{0xff}), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := (ResourceTarget{Parent: testParent(testID("parent")), ItemID: test.itemID}).Valid(); got != test.valid {
				t.Fatalf("valid = %t, want %t", got, test.valid)
			}
		})
	}
}

func TestResourceTargetParentBounds(t *testing.T) {
	id := uuid.New()
	for _, kind := range []string{"a", "kind.v2-example_x", strings.Repeat("a", 63)} {
		if !(ResourceTarget{Parent: db.ParentRef{Kind: kind, ID: id}, ItemID: "opaque/id"}).Valid() {
			t.Errorf("rejected valid parent kind %q", kind)
		}
	}
	for _, kind := range []string{"", "Kind", "a:b", "a b", "a\n", "1a", "_test", "ä", strings.Repeat("a", 64)} {
		target := ResourceTarget{Parent: db.ParentRef{Kind: kind, ID: id}, ItemID: "opaque/id"}
		if target.Valid() {
			t.Errorf("accepted invalid parent kind %q", kind)
		}
		grant := db.CredentialGrant{EnvironmentID: uuid.New(), Parent: &target.Parent, Role: string(RelationViewer)}
		if _, err := CredentialGrantParents([]db.CredentialGrant{grant}); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Errorf("credential accepted invalid parent kind %q: %v", kind, err)
		}
	}
}
