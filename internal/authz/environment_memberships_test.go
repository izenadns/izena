package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/openfga/openfga/pkg/storage"
)

type nonOwnerMembershipFailure struct {
	tupleReader
}

func (s nonOwnerMembershipFailure) Read(ctx context.Context, store string, filter storage.ReadFilter, opts storage.ReadOptions) (storage.TupleIterator, error) {
	if filter.User != "" && filter.Object == "environment:" && filter.Relation != string(RelationOwner) {
		return nil, ErrAuthorizationStore
	}
	return s.tupleReader.Read(ctx, store, filter, opts)
}

func TestOwnerRetentionDoesNotDependOnOtherRoles(t *testing.T) {
	ctx := t.Context()
	user, backup := User("removed"), User("backup")
	activity := relationshipActivityFake{user: true, backup: true}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	for _, role := range membershipRelations {
		if err := adapter.Ensure(ctx, user, role, Environment("production")); err != nil {
			t.Fatal(err)
		}
	}
	for _, group := range []Principal{Group("first"), Group("second")} {
		if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
			t.Fatal(err)
		}
		if err := adapter.Ensure(ctx, group, RelationOwner, Environment("production")); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.Ensure(ctx, backup, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	reader := adapter.tuples
	adapter.tuples = nonOwnerMembershipFailure{reader}
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, user); err != nil {
		t.Fatalf("valid ownership depends on unrelated role reads: %v", err)
	}
	activity[backup] = false
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("last effective owners could be removed: %v", err)
	}
	adapter.tuples = reader
	grants, err := adapter.ReadPrincipalEnvironmentGrants(ctx, user, "production")
	if err != nil || len(grants) != len(membershipRelations) {
		t.Fatalf("public membership listing = %+v, %v; want all direct roles", grants, err)
	}
	for _, role := range membershipRelations {
		if targets, ok := grants[role]; !ok || len(targets) != 0 {
			t.Fatalf("missing environment-wide membership for %s: %+v", role, grants)
		}
	}
}

func TestDisabledPrincipalsDoNotRetainEnvironmentOwnership(t *testing.T) {
	user, serviceAccount := User("owner-user"), ServiceAccount("disabled-owner")
	activity := relationshipActivityFake{user: true, serviceAccount: false}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	for _, principal := range []Principal{user, serviceAccount} {
		if err := adapter.Ensure(t.Context(), principal, RelationOwner, Environment("production")); err != nil {
			t.Fatal(err)
		}
	}
	hasOwner, err := adapter.hasRemainingOwner(t.Context(), "production", nil)
	if err != nil || !hasOwner {
		t.Fatalf("active user owner was not recognized: %v, %v", hasOwner, err)
	}
	group, inactiveMember := Group("inactive-owners"), User("disabled-member")
	if err := adapter.ReplaceGroupMembers(t.Context(), group.ID, activeGroupMembers(inactiveMember)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Ensure(t.Context(), group, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	activity[inactiveMember] = false
	hasOwner, err = adapter.hasRemainingOwner(t.Context(), "production", []Principal{user})
	if err != nil || hasOwner {
		t.Fatalf("disabled user group or disabled service account retained ownership: %v, %v", hasOwner, err)
	}
}

func TestEnvironmentOwnerGrantRetention(t *testing.T) {
	for _, test := range []struct {
		name      string
		principal Principal
		active    bool
		member    bool
		other     bool
		deleted   bool
		want      error
	}{
		{name: "sole user", principal: User("owner"), active: true, want: ErrLastOwner},
		{name: "sole service account", principal: ServiceAccount("owner"), active: true, want: ErrLastOwner},
		{name: "sole populated group", principal: Group("owners"), active: true, member: true, want: ErrLastOwner},
		{name: "empty group", principal: Group("owners")},
		{name: "disabled user", principal: User("owner")},
		{name: "disabled service account", principal: ServiceAccount("owner")},
		{name: "group with disabled member", principal: Group("owners"), member: true},
		{name: "another active owner", principal: User("owner"), active: true, other: true},
		{name: "deleted environment", principal: User("owner"), active: true, deleted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			member, other := User("member"), User("other")
			activity := relationshipActivityFake{test.principal: test.active, member: test.active, other: true}
			adapter, cleanup := newTestAdapter(t, activity)
			t.Cleanup(cleanup)
			if test.deleted {
				adapter.environmentExists = func(context.Context, string) (bool, error) { return false, nil }
			}
			ctx := t.Context()
			if test.member {
				if err := adapter.ReplaceGroupMembers(ctx, test.principal.ID, activeGroupMembers(member)); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.Ensure(ctx, test.principal, RelationOwner, Environment("production")); err != nil {
				t.Fatal(err)
			}
			if test.other {
				if err := adapter.Ensure(ctx, other, RelationOwner, Environment("production")); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.EnsureEnvironmentOwnerRetained(ctx, test.principal, "production"); !errors.Is(err, test.want) {
				t.Fatalf("owner grant removal = %v, want %v", err, test.want)
			}
		})
	}
}

func TestServiceAccountNeedsCredentialToRetainEnvironmentOwnership(t *testing.T) {
	activity := &administratorCredentialActivity{}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	ctx := t.Context()
	environment, owner, machine := Environment("production"), User("operator"), ServiceAccount("automation")
	for _, principal := range []Principal{owner, machine} {
		if err := adapter.Ensure(ctx, principal, RelationOwner, environment); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.ID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("credentialless machine retained ownership: %v", err)
	}
	activity.hasCredential = true
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.ID); err != nil {
		t.Fatalf("machine with an enabled credential did not retain ownership: %v", err)
	}
}

func TestHumanOwnerNeedsConfiguredSignInToRetainOwnership(t *testing.T) {
	owner, unavailable := User("owner"), User("unavailable")
	adapter, cleanup := newTestAdapter(t, administratorCredentialActivity{unavailable: unavailable})
	t.Cleanup(cleanup)
	ctx := t.Context()
	environment := Environment("production")
	for _, principal := range []Principal{owner, unavailable} {
		if err := adapter.Ensure(ctx, principal, RelationOwner, environment); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.EnsureEnvironmentOwnerRetained(ctx, owner, environment.ID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("owner replacement with an unavailable provider = %v; want last-owner conflict", err)
	}
}

func TestEnvironmentOwnerRemovalIncludesAllAffectedGroups(t *testing.T) {
	ctx := t.Context()
	user, other := User("owner"), User("other")
	activity := relationshipActivityFake{user: true, other: false}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	if err := adapter.Ensure(ctx, user, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	for _, group := range []Principal{Group("first"), Group("second")} {
		if err := adapter.Ensure(ctx, group, RelationOwner, Environment("production")); err != nil {
			t.Fatal(err)
		}
		if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user, other)); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("removing the direct owner and both effective group owners = %v", err)
	}
	activity[other] = true
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, user); err != nil {
		t.Fatalf("groups retain another active member: %v", err)
	}
	if err := adapter.Ensure(ctx, user, RelationOwner, Environment("staging")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, user); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("another affected environment loses its only owner: %v", err)
	}
}

func TestEnvironmentOwnerRemovalIgnoresAlreadyDisabledOwners(t *testing.T) {
	ctx := t.Context()
	first, second := User("first"), User("second")
	activity := relationshipActivityFake{first: true, second: true}
	adapter, cleanup := newTestAdapter(t, activity)
	t.Cleanup(cleanup)
	for _, owner := range []Principal{first, second} {
		if err := adapter.Ensure(ctx, owner, RelationOwner, Environment("production")); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, first); err != nil {
		t.Fatal(err)
	}
	activity[first] = false
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, first); err != nil {
		t.Fatalf("retrying cleanup of an inactive owner: %v", err)
	}
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, second); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("disabled owner allowed removal of the last active owner: %v", err)
	}
	delete(activity, second)
	if err := adapter.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, second); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("activity lookup failure was hidden: %v", err)
	}
}

func TestRelationshipAdapterListsDirectMembershipsAndCountsOwners(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	principal := User("user-1")
	if err := adapter.Ensure(ctx, principal, RelationOwner, Environment("environment-1")); err != nil {
		t.Fatalf("Ensure(owner) error = %v", err)
	}
	if err := adapter.Ensure(ctx, principal, RelationViewer, Environment("environment-2")); err != nil {
		t.Fatalf("Ensure(viewer) error = %v", err)
	}
	otherEnvironment, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "environment-1")
	if targets, ok := otherEnvironment[RelationOwner]; err != nil || len(otherEnvironment) != 1 || !ok || len(targets) != 0 {
		t.Fatalf("environment-1 grants = %+v, %v; want only the direct owner role", otherEnvironment, err)
	}
	serverID := uuid.NewString()
	parents := testServerParents{serverID: "environment-2"}
	adapter.serverEnvironment = parents.lookup
	targets := []ZoneTarget{{ServerID: serverID, ZoneID: "a.example."}, {ServerID: serverID, ZoneID: "z.example."}}
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationOperator, "environment-2", []ZoneTarget{targets[1], targets[0]}); err != nil {
		t.Fatal(err)
	}
	allGrants, err := adapter.ReadEnvironmentGrants(ctx, "environment-2")
	if err != nil {
		t.Fatal(err)
	}
	principalGrants, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "environment-2")
	if err != nil {
		t.Fatal(err)
	}
	for _, grants := range []map[Relation][]ZoneTarget{allGrants[principal], principalGrants} {
		viewer, viewerExists := grants[RelationViewer]
		if len(grants) != 2 || !viewerExists || len(viewer) != 0 || !slices.Equal(grants[RelationOperator], targets) {
			t.Fatalf("grants = %+v, want environment viewer and selected operator with sorted targets", grants)
		}
	}
	if err := adapter.EnsureEnvironmentGrant(ctx, principal, RelationViewer, "environment-2", targets); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.ReadEnvironmentGrants(ctx, "environment-2"); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("environment-wide and selected viewer grant = %v; want inconsistent store error", err)
	}
	if _, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "environment-2"); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("conflicting principal grants = %v; want inconsistent store error", err)
	}
	delete(parents, serverID)
	grants, err := adapter.ReadPrincipalEnvironmentGrants(ctx, principal, "environment-2")
	if viewer, ok := grants[RelationViewer]; err != nil || len(grants) != 1 || !ok || len(viewer) != 0 {
		t.Fatalf("active grants after detach = %+v, %v; want only environment viewer", grants, err)
	}
	if removed, err := adapter.DeleteServerZoneGrants(ctx, "environment-2", serverID); err != nil || !removed {
		t.Fatalf("pending detached grants are unavailable to clean up: %v", err)
	}
	if removed, err := adapter.DeleteServerZoneGrants(ctx, "environment-2", serverID); err != nil || removed {
		t.Fatalf("cleanup left detached grants: %v", err)
	}
}

func TestRelationshipAdapterReadsAllMemberships(t *testing.T) {
	adapter, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	user := User("user-1")
	for i := range 1001 {
		if err := adapter.Ensure(t.Context(), user, RelationOwner, Environment(fmt.Sprintf("environment-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	memberships, err := readTestMemberships(t.Context(), adapter, user)
	if err != nil || len(memberships) != 1001 {
		t.Fatalf("ListMemberships() = %d memberships, %v; want 1001", len(memberships), err)
	}
}
