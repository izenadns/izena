package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func (a *RelationshipAdapter) replaceTestGroupMembers(ctx context.Context, groupID uuid.UUID, desired map[Principal]bool) error {
	var hasUsableMember bool
	for member, active := range desired {
		usable, _ := a.activity.PrincipalEligibleForRetention(ctx, member)
		hasUsableMember = hasUsableMember || active && usable
	}
	return a.ReplaceGroupMembers(ctx, groupID, desired, hasUsableMember, func() error {
		group := Group(groupID)
		affected, err := a.AffectedOwnerEnvironments(ctx, group, new(true))
		if err != nil {
			return err
		}
		return a.CheckEnvironmentOwnersAfterRemoval(ctx, group, affected)
	})
}

func TestGroupMemberReplacementRetainsGlobalAdministration(t *testing.T) {
	ctx := t.Context()
	unavailable := User(testID("unavailable"))
	adapter := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	group, member := Group(uuid.New()), User(testID("member"))
	if err := adapter.EnsureGlobalAdministrator(ctx, group); err != nil {
		t.Fatal(err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, member); err != nil {
		t.Fatalf("revoking a direct grant with an inherited fallback = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, member); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("revoking an inherited grant directly = %v, want missing grant", err)
	}
	if _, err := adapter.AffectedOwnerEnvironments(ctx, member, new(false)); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("removing the last member identity = %v, want last-admin denial", err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, nil); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("removing the last administrator group member = %v", err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("replacement with a member whose provider is unavailable = %v", err)
	}
	other := User(testID("other"))
	if err := adapter.EnsureGlobalAdministrator(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); err != nil {
		t.Fatalf("another administrator permits replacement: %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, other); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("group whose member cannot sign in does not retain administration: %v", err)
	}
}

func TestGroupOwnerReplacementRequiresConfiguredSignIn(t *testing.T) {
	ctx := t.Context()
	unavailable := User(testID("unavailable"))
	adapter := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	group, member := Group(uuid.New()), User(testID("member"))
	if err := adapter.ChangeEnvironmentGrant(ctx, group, "", RelationOwner, uuid.New(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(unavailable)); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("group owner replacement with an unavailable provider = %v; want last-owner conflict", err)
	}
}
