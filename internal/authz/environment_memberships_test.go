package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestDisabledPrincipalsDoNotRetainEnvironmentOwnership(t *testing.T) {
	environmentID := uuid.New()
	user, serviceAccount := User(testID("owner-user")), ServiceAccount(testID("disabled-owner"))
	activity := relationshipActivityFake{user: true, serviceAccount: false}
	adapter := newTestAdapter(t, activity)
	for _, principal := range []Principal{user, serviceAccount} {
		if err := adapter.ChangeEnvironmentGrant(t.Context(), principal, "", RelationOwner, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.requireEnvironmentOwner(t.Context(), environmentID, Principal{}); err != nil {
		t.Fatalf("active user owner was not recognized: %v", err)
	}
	group, inactiveMember := Group(uuid.New()), User(testID("disabled-member"))
	if err := adapter.ReplaceGroupMembers(t.Context(), group.ID, activeGroupMembers(inactiveMember)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangeEnvironmentGrant(t.Context(), group, "", RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	activity[inactiveMember] = false
	if err := adapter.requireEnvironmentOwner(t.Context(), environmentID, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("disabled user group or disabled service account retained ownership: %v", err)
	}
}

func TestEnvironmentOwnerGrantRetention(t *testing.T) {
	environmentID := uuid.New()
	for _, test := range []struct {
		name      string
		principal Principal
		active    bool
		member    bool
		other     bool
		want      error
	}{
		{name: "sole user", principal: User(testID("owner")), active: true, want: ErrLastOwner},
		{name: "sole service account", principal: ServiceAccount(testID("owner")), active: true, want: ErrLastOwner},
		{name: "sole populated group", principal: Group(uuid.New()), active: true, member: true},
		{name: "empty group", principal: Group(uuid.New())},
		{name: "disabled user", principal: User(testID("owner"))},
		{name: "disabled service account", principal: ServiceAccount(testID("owner"))},
		{name: "group with disabled member", principal: Group(uuid.New()), member: true},
		{name: "another active owner", principal: User(testID("owner")), active: true, other: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			member, other := User(testID("member")), User(testID("other"))
			activity := relationshipActivityFake{test.principal: test.active, member: test.active, other: true}
			adapter := newTestAdapter(t, activity)
			ctx := t.Context()
			if test.member {
				if err := adapter.ReplaceGroupMembers(ctx, test.principal.ID, activeGroupMembers(member)); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.ChangeEnvironmentGrant(ctx, test.principal, "", RelationOwner, environmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			if test.other {
				if err := adapter.ChangeEnvironmentGrant(ctx, other, "", RelationOwner, environmentID, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.EnsureEnvironmentOwnerRetained(ctx, test.principal, environmentID); !errors.Is(err, test.want) {
				t.Fatalf("owner grant removal = %v, want %v", err, test.want)
			}
		})
	}
}

func TestServiceAccountNeedsCredentialToRetainEnvironmentOwnership(t *testing.T) {
	activity := &administratorCredentialActivity{}
	adapter := newTestAdapter(t, activity)
	ctx := t.Context()
	environment, owner, machine := Environment(uuid.New()), User(testID("operator")), ServiceAccount(testID("automation"))
	for _, principal := range []Principal{owner, machine} {
		if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.EnvironmentID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("credentialless machine retained ownership: %v", err)
	}
	activity.hasCredential = true
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.EnvironmentID); err != nil {
		t.Fatalf("machine with an enabled credential did not retain ownership: %v", err)
	}
}

func TestHumanOwnerNeedsConfiguredSignInToRetainOwnership(t *testing.T) {
	owner, unavailable := User(testID("owner")), User(testID("unavailable"))
	adapter := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	ctx := t.Context()
	environment := Environment(uuid.New())
	for _, principal := range []Principal{owner, unavailable} {
		if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.EnvironmentID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("owner replacement with an unavailable provider = %v; want last-owner conflict", err)
	}
}

func TestEnvironmentOwnerRemovalChecksOnlyDirectGrants(t *testing.T) {
	production := uuid.New()
	ctx := t.Context()
	user, other := User(testID("owner")), User(testID("other"))
	activity := relationshipActivityFake{user: true, other: false}
	adapter := ownerRetentionTestAdapter(t, activity)
	for _, group := range []Principal{Group(uuid.New()), Group(uuid.New())} {
		if err := adapter.ChangeEnvironmentGrant(ctx, group, "", RelationOwner, production, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user, other)); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, user); err != nil {
		t.Fatalf("removing a user whose only grants are inherited through groups: %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, user, "", RelationOwner, production, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("group membership did not preserve the last direct owner: %v", err)
	}
	activity[other] = true
	if err := adapter.CheckEnvironmentOwnersAfterRemoval(ctx, user, []uuid.UUID{production}); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("an active group member counted toward direct ownership: %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, other, "", RelationOwner, production, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, user); err != nil {
		t.Fatalf("another direct owner permits removal: %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, user, "", RelationOwner, uuid.New(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("another affected environment loses its only owner: %v", err)
	}
}

func TestEnvironmentOwnerRemovalIgnoresAlreadyDisabledOwners(t *testing.T) {
	ctx := t.Context()
	first, second := User(testID("first")), User(testID("second"))
	activity := relationshipActivityFake{first: true, second: true}
	adapter := ownerRetentionTestAdapter(t, activity)
	environmentID := uuid.New()
	for _, owner := range []Principal{first, second} {
		if err := adapter.ChangeEnvironmentGrant(ctx, owner, "", RelationOwner, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, first); err != nil {
		t.Fatal(err)
	}
	activity[first] = false
	if err := adapter.checkTestOwnersAfterRemoval(ctx, first); err != nil {
		t.Fatalf("retrying cleanup of an inactive owner: %v", err)
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, second); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("disabled owner allowed removal of the last active owner: %v", err)
	}
	delete(activity, second)
	if affected, err := adapter.AffectedOwnerEnvironments(ctx, second, new(false)); err != nil || len(affected) != 0 {
		t.Fatalf("known ineligible owner required another lookup: %v, %v", affected, err)
	}
	if err := adapter.checkTestOwnersAfterRemoval(ctx, second); !errors.Is(err, ErrAuthorizationStore) || errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("activity lookup failure = %v, want ErrAuthorizationStore", err)
	}
}

func TestRelationshipAdapterReadsPersistedGrantsForCleanup(t *testing.T) {
	firstEnvironment, secondEnvironment := uuid.New(), uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	principal := User(testID("user-1"))
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOwner, firstEnvironment, nil, nil); err != nil {
		t.Fatalf("Ensure(owner) error = %v", err)
	}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, secondEnvironment, nil, nil); err != nil {
		t.Fatalf("Ensure(viewer) error = %v", err)
	}
	otherEnvironment, err := adapter.ReadEnvironmentGrants(ctx, firstEnvironment, principal)
	if err != nil || len(otherEnvironment) != 1 || otherEnvironment[0] != (Relationship{Principal: principal, Relation: RelationOwner, Resource: Environment(firstEnvironment)}) {
		t.Fatalf("environment-1 grants = %+v, %v; want only the direct owner role", otherEnvironment, err)
	}
	parentID := uuid.New()
	untouched := ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/a"}
	targets := []ResourceTarget{{Parent: testParent(parentID), ItemID: "item/z"}, {Parent: testParent(parentID), ItemID: "item/a"}, untouched}
	if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationOperator, secondEnvironment, nil, targets); err != nil {
		t.Fatal(err)
	}
	grants, err := adapter.ReadEnvironmentGrants(ctx, secondEnvironment, principal)
	if err != nil || len(grants) != 4 {
		t.Fatalf("persisted grants = %+v, %v; want one broad and three scoped grants", grants, err)
	}
	if removed, err := adapter.DeleteResourceGrants(ctx, Parent(secondEnvironment, testParent(uuid.Nil))); !errors.Is(err, ErrInvalidResource) || removed {
		t.Fatalf("cleanup accepted a missing parent ID: %t, %v", removed, err)
	}
	parent := Parent(secondEnvironment, testParent(parentID))
	if removed, err := adapter.DeleteResourceGrants(ctx, parent); err != nil || !removed {
		t.Fatalf("pending detached grants are unavailable to clean up: %v", err)
	}
	if removed, err := adapter.DeleteResourceGrants(ctx, parent); err != nil || removed {
		t.Fatalf("cleanup left detached grants: %v", err)
	}
	grants, err = adapter.ReadEnvironmentGrants(ctx, secondEnvironment, principal)
	if err != nil || len(grants) != 2 || grants[0].Relation != RelationViewer || grants[0].Resource != Environment(secondEnvironment) ||
		grants[1].Relation != RelationOperator || grants[1].Resource != Item(secondEnvironment, untouched) {
		t.Fatalf("active grants after cleanup = %+v, %v; want environment viewer and the other parent's grant", grants, err)
	}
}

func ownerRetentionTestAdapter(t *testing.T, activity relationshipActivityFake) *RelationshipAdapter {
	t.Helper()
	admin := User(testID("global-administrator"))
	activity[admin] = true
	adapter := newTestAdapter(t, activity)
	if err := adapter.EnsureGlobalAdministrator(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	return adapter
}

func (a *RelationshipAdapter) checkTestOwnersAfterRemoval(ctx context.Context, principal Principal) error {
	affected, err := a.AffectedOwnerEnvironments(ctx, principal, nil)
	if err != nil {
		return err
	}
	return a.CheckEnvironmentOwnersAfterRemoval(ctx, principal, affected)
}
