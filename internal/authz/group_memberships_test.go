package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestRelationshipAdapterSupportsGroupMembershipAndEnvironmentGrants(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	parents := useTestServerParents(adapter)
	group := Group("group-1")
	member := User("user-1")
	environment := Environment("environment-1")

	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatalf("ReplaceGroupMembers() error = %v", err)
	}
	if err := adapter.Ensure(ctx, group, RelationViewer, environment); err != nil {
		t.Fatalf("Ensure(group grant) error = %v", err)
	}
	target := ZoneTarget{ServerID: uuid.NewString(), ZoneID: "example.org."}
	parents[target.ServerID] = environment.ID
	if err := adapter.EnsureEnvironmentGrant(ctx, group, RelationOperator, environment.ID, []ZoneTarget{target}); err != nil {
		t.Fatalf("EnsureZone(group grant) error = %v", err)
	}
	members, err := adapter.ListGroupMembers(ctx, group.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers() error = %v", err)
	}
	if len(members) != 1 || members[0] != member {
		t.Fatalf("ListGroupMembers() = %+v, want [%+v]", members, member)
	}
	groups, err := adapter.listGroupIDsForUser(ctx, member.ID)
	if err != nil {
		t.Fatalf("listGroupIDsForUser() error = %v", err)
	}
	if len(groups) != 1 || groups[0] != group.ID {
		t.Fatalf("listGroupIDsForUser() = %+v, want [%s]", groups, group.ID)
	}
	allowed, err := adapter.Check(ctx, member, RelationViewer, environment)
	if err != nil || !allowed {
		t.Fatalf("group-derived Check() = (%t, %v), want (true, nil)", allowed, err)
	}
	grants, err := adapter.ReadEnvironmentGrants(ctx, environment.ID)
	if err != nil {
		t.Fatalf("ReadEnvironmentGrants() error = %v", err)
	}
	viewer, exists := grants[group][RelationViewer]
	if len(grants) != 1 || !exists || len(viewer) != 0 {
		t.Fatalf("ReadEnvironmentGrants() = %+v, want group viewer grant", grants)
	}
	zoneGrants, err := adapter.ListPrincipalScopedGrants(ctx, member, environment.ID)
	if err != nil {
		t.Fatalf("ListPrincipalScopedGrants(group-derived) error = %v", err)
	}
	if len(zoneGrants) != 1 || zoneGrants[0].ServerID != target.ServerID || zoneGrants[0].Relation != RelationOperator || zoneGrants[0].ZoneID != target.ZoneID {
		t.Fatalf("ListPrincipalScopedGrants() = %+v, want group-derived operator grant", zoneGrants)
	}
}

func TestGroupMemberReplacementRetainsAnActiveOwner(t *testing.T) {
	ctx := t.Context()
	active, disabled, other := User("active"), User("disabled"), User("other")
	// The proposed member is already known to be inactive under the lock.
	activity := relationshipActivityFake{active: true, other: true}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	group := Group("owners")
	current := []Principal{active, disabled}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(current...)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Ensure(ctx, group, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, map[Principal]bool{disabled: false}); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("removing the last active owner group member = %v", err)
	}
	members, err := adapter.ListGroupMembers(ctx, group.ID)
	if err != nil || len(members) != 2 {
		t.Fatalf("rejected replacement changed group members: %v, %v", members, err)
	}
	if err := adapter.Ensure(ctx, other, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, map[Principal]bool{disabled: false}); err != nil {
		t.Fatalf("another active owner permits replacement: %v", err)
	}
}

func TestGroupMemberReplacementRetainsGlobalAdministration(t *testing.T) {
	ctx := t.Context()
	unavailable := User("unavailable")
	adapter, cleanup := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	t.Cleanup(cleanup)
	group, member := Group("admins"), User("member")
	if err := adapter.EnsureGlobalAdministrator(ctx, group); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("removing the last administrator group member = %v", err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("replacement with a member whose provider is unavailable = %v", err)
	}
	other := User("other")
	if err := adapter.EnsureGlobalAdministrator(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); err != nil {
		t.Fatalf("another administrator permits replacement: %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, other); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("group whose member cannot sign in does not retain administration: %v", err)
	}
}

func TestGroupOwnerReplacementRequiresConfiguredSignIn(t *testing.T) {
	ctx := t.Context()
	unavailable := User("unavailable")
	adapter, cleanup := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	t.Cleanup(cleanup)
	group, member := Group("owners"), User("member")
	if err := adapter.Ensure(ctx, group, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("group owner replacement with an unavailable provider = %v; want last-owner conflict", err)
	}
}

func TestOnlyPopulatedGroupsRetainEnvironmentOwnership(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	group := Group("group-1")
	environment := Environment("environment-1")
	if err := adapter.Ensure(ctx, group, RelationOwner, environment); err != nil {
		t.Fatalf("Ensure(group owner) error = %v", err)
	}
	hasOwner, err := adapter.hasRemainingOwner(ctx, environment.ID, nil)
	if err != nil || hasOwner {
		t.Fatalf("empty group retained ownership: %v, %v", hasOwner, err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(User("user-1"))); err != nil {
		t.Fatalf("ReplaceGroupMembers() error = %v", err)
	}
	hasOwner, err = adapter.hasRemainingOwner(ctx, environment.ID, nil)
	if err != nil || !hasOwner {
		t.Fatalf("populated group did not retain ownership: %v, %v", hasOwner, err)
	}
}

func TestRelationshipAdapterReplacesGroupMembersAtomically(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	groupID := "group-1"
	first, second := User("user-1"), User("user-2")
	if err := adapter.ReplaceGroupMembers(ctx, groupID, activeGroupMembers(first)); err != nil {
		t.Fatalf("ReplaceGroupMembers(first) error = %v", err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, groupID, activeGroupMembers(second)); err != nil {
		t.Fatalf("ReplaceGroupMembers() error = %v", err)
	}
	members, err := adapter.ListGroupMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("ListGroupMembers() error = %v", err)
	}
	if len(members) != 1 || members[0] != second {
		t.Fatalf("members after replacement = %+v, want [%+v]", members, second)
	}
}
