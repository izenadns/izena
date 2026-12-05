package authz

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestGroupsDoNotReplaceDirectAdministratorsOrOwners(t *testing.T) {
	ctx := t.Context()
	adapter := newTestAdapter(t, administratorCredentialActivity{})
	owner, backup, member := User(testID("owner")), User(testID("backup")), User(testID("group member"))
	group, environment := Group(uuid.New()), uuid.New()
	if err := adapter.GrantInitialAccess(ctx, environment, []Principal{owner, group}); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("group allowed removal of the last direct administrator: %v", err)
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("group allowed removal of the last direct owner: %v", err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatalf("editing a group with direct administrators and owners in place: %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, group); err != nil {
		t.Fatalf("revoking a group's administrator grant: %v", err)
	}
	if err := adapter.GrantInitialAccess(ctx, environment, []Principal{backup}); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); err != nil {
		t.Fatalf("another direct administrator should permit revocation: %v", err)
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment); err != nil {
		t.Fatalf("another direct owner should permit revocation: %v", err)
	}
}
