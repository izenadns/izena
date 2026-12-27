package authz

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestPrincipalGrantCleanupPreservesOtherPrincipals(t *testing.T) {
	detached := uuid.New()
	for _, principal := range []Principal{User(uuid.New()), Group(uuid.New()), ServiceAccount(uuid.New())} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			ctx := t.Context()
			environment := Environment(uuid.New())
			target := ResourceTarget{Parent: testParent(testID("parent-1")), ItemID: "example."}
			other := User(uuid.New())
			for _, subject := range []Principal{principal, other} {
				if err := adapter.ChangeEnvironmentGrant(ctx, subject, "", RelationViewer, environment.EnvironmentID, nil, nil); err != nil {
					t.Fatal(err)
				}
				if err := adapter.ChangeEnvironmentGrant(ctx, subject, "", RelationOperator, environment.EnvironmentID, nil, []ResourceTarget{target}); err != nil {
					t.Fatal(err)
				}
				if err := adapter.EnsureGlobalAdministrator(ctx, subject); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, detached, nil, []ResourceTarget{target}); err != nil {
				t.Fatal(err)
			}
			groupID := uuid.New()
			members := []Principal{other}
			if principal.Kind == PrincipalUser {
				members = append(members, principal)
			}
			if principal.Kind == PrincipalGroup {
				if err := adapter.ReplaceGroupMembers(ctx, principal.ID, activeGroupMembers(other)); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ReplaceGroupMembers(ctx, groupID, activeGroupMembers(members...)); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := adapter.DeletePrincipalGrants(ctx, principal); err != nil {
					t.Fatal(err)
				}
			}
			for _, id := range []uuid.UUID{environment.EnvironmentID, detached} {
				grants, err := adapter.ReadEnvironmentGrants(ctx, id, principal)
				if err != nil || len(grants) != 0 {
					t.Fatalf("remaining grants in %s = %v, %v", id, grants, err)
				}
			}
			admins, err := adapter.ListGlobalAdministrators(ctx)
			if err != nil || !slices.Equal(admins, []Principal{other}) {
				t.Fatalf("direct administrators after cleanup = %v, %v; want only %v", admins, err, other)
			}
			retained, err := adapter.ReadEnvironmentGrants(ctx, environment.EnvironmentID, other)
			if err != nil || len(retained) != 2 {
				t.Fatalf("other principal's grants = %v, %v", retained, err)
			}
			if admin, err := adapter.ResourceRole(ctx, other, System(), RelationAdmin); err != nil || admin != RelationAdmin {
				t.Fatalf("other administrator = %v, %v", admin, err)
			}
			if principal.Kind == PrincipalGroup {
				members, err := adapter.ListGroupMembers(ctx, principal.ID)
				if err != nil || len(members) != 0 {
					t.Fatalf("deleted group members = %v, %v", members, err)
				}
			}
			remainingMembers, err := adapter.ListGroupMembers(ctx, groupID)
			if err != nil || !slices.Equal(remainingMembers, []Principal{other}) {
				t.Fatalf("remaining group members = %v, %v", remainingMembers, err)
			}
		})
	}
}

func TestEnvironmentGrantRemovalIsScopedAndRepeatable(t *testing.T) {
	production, staging := uuid.New(), uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	owner := User(testID("owner"))
	target := ResourceTarget{Parent: testParent(testID("parent-1")), ItemID: "example."}
	for _, id := range []uuid.UUID{production, staging} {
		if err := adapter.ChangeEnvironmentGrant(ctx, owner, "", RelationOwner, id, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := adapter.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, id, nil, []ResourceTarget{target}); err != nil {
			t.Fatal(err)
		}
	}
	for _, wantRemoved := range []bool{true, false} {
		if removed, err := adapter.DeleteResourceGrants(ctx, Environment(production)); err != nil || removed != wantRemoved {
			t.Fatalf("DeleteResourceGrants() = %t, %v", removed, err)
		}
	}
	grants, err := adapter.ReadEnvironmentGrants(ctx, staging, owner)
	if err != nil || len(grants) != 2 || grants[0].Resource != Environment(staging) || grants[1].Resource.EnvironmentID != staging {
		t.Fatalf("remaining grants = %v, %v", grants, err)
	}
}
