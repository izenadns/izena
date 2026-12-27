package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestGroupsDoNotCountTowardDirectGrantRetention(t *testing.T) {
	ctx := t.Context()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	owner, backup, member := User(uuid.New()), User(uuid.New()), User(uuid.New())
	group := Group(uuid.New())
	environment := uuid.New()
	if err := adapter.GrantInitialAccess(ctx, environment, []Principal{owner, group}); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("group allowed revocation of the last direct administrator", err)
	}
	if _, err := adapter.AffectedOwnerEnvironments(ctx, owner, nil); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("group allowed disabling the last direct administrator", err)
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("group allowed removal of the last direct owner: %v", err)
	}
	if role, err := adapter.ResourceRole(ctx, member, System(), RelationAdmin); err != nil || role != RelationAdmin {
		t.Fatalf("member's role before group grant revocation = %q, %v", role, err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, group); err != nil {
		t.Fatal("revoking a group administrator", err)
	}
	if role, err := adapter.ResourceRole(ctx, member, System(), RelationAdmin); err != nil || role != "" {
		t.Fatalf("member's role after group grant revocation = %q, %v", role, err)
	}
	if members, err := adapter.ListGroupMembers(ctx, group.ID); err != nil || !slices.Equal(members, []Principal{member}) {
		t.Fatalf("membership after group grant revocation = %v, %v", members, err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal("clearing membership after group grant revocation", err)
	}
	if members, err := adapter.ListGroupMembers(ctx, group.ID); err != nil || len(members) != 0 {
		t.Fatalf("members after clearing the group = %v, %v", members, err)
	}
	if err := adapter.GrantInitialAccess(ctx, environment, []Principal{backup}); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); err != nil {
		t.Fatal("another usable direct administrator should permit revocation", err)
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment); err != nil {
		t.Fatalf("another direct owner should permit revocation: %v", err)
	}
}

func TestGroupDiscoveryTracksManualAndDirectoryMemberships(t *testing.T) {
	ctx := t.Context()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	user := User(uuid.New())
	subject, err := user.tupleValue()
	if err != nil {
		t.Fatal(err)
	}
	manual, directory := uuid.New(), uuid.New()
	if err := adapter.ReplaceGroupMembers(ctx, manual, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceDirectoryGroupMemberships(ctx, user.ID, []uuid.UUID{directory}); err != nil {
		t.Fatal(err)
	}
	groups, err := adapter.listObjects(ctx, subject, "group", RelationMember)
	if err != nil || len(groups) != 2 || !slices.Contains(groups, manual) || !slices.Contains(groups, directory) {
		t.Fatalf("effective memberships = %v, %v; want both groups", groups, err)
	}
	if err := adapter.ReplaceDirectoryGroupMemberships(ctx, user.ID, nil); err != nil {
		t.Fatal(err)
	}
	groups, err = adapter.listObjects(ctx, subject, "group", RelationMember)
	if err != nil || !slices.Equal(groups, []uuid.UUID{manual}) {
		t.Fatalf("memberships after directory removal = %v, %v; want only %v", groups, err, manual)
	}
}

func TestGroupAdministrationRequiresAUserSession(t *testing.T) {
	ctx := t.Context()
	a := newTestAdapter(t, activeTestPrincipals{})
	user, group := User(uuid.New()), Group(uuid.New())
	if err := a.EnsureGlobalAdministrator(ctx, group); err != nil {
		t.Fatal(err)
	}
	if err := a.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	authorizer, err := NewRequestAuthorizer(a.ResourceRole,
		activeTestPrincipals{}.AllowsBrowserPrincipal,
		func(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
			return db.APITokenRecord{UserID: user.ID, ID: id, Grants: []db.CredentialGrant{}}, nil
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizer.RequireGlobalAdministrator(ctx, user); err != nil {
		t.Fatal("member did not inherit group administration", err)
	}
	for _, invalid := range []Principal{{}, User(uuid.Nil), {ID: uuid.New()}, group, {Kind: PrincipalSystem, ID: uuid.New()}} {
		if err := authorizer.RequireGlobalAdministrator(ctx, invalid); !errors.Is(err, ErrForbidden) {
			t.Fatal("non-request principal admitted", err)
		}
		if role, err := a.ResourceRole(ctx, invalid, System(), RelationAdmin); role != "" || !errors.Is(err, ErrInvalidPrincipal) {
			t.Fatal("non-request principal reached the authorization model", err)
		}
	}
	for _, read := range []bool{false, true} {
		request, token, err := authorizer.ResolveBearerCredential(ctx, uuid.New(), read)
		if err != nil {
			t.Fatal(err)
		}
		if err := authorizer.RequireGlobalAdministrator(request, token); !errors.Is(err, ErrForbidden) {
			t.Fatal("personal credential inherited the user's group administration", err)
		}
	}
	admins, err := a.ListGlobalAdministrators(ctx)
	if err != nil || !slices.Equal(admins, []Principal{group}) {
		t.Fatal("administrator listing expanded the group", admins, err)
	}
	if err := a.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := authorizer.RequireGlobalAdministrator(ctx, user); !errors.Is(err, ErrForbidden) {
		t.Fatal("removed member retained administrator access", err)
	}
}
