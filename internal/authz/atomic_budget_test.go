package authz

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
)

func TestAtomicRelationshipBudgetSupportsMaximumGroupReplacement(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	assertMaximumGroupReplacement(t, a)
}

func TestScopedGrantsRemainManageableBeyondOneThousandTuples(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	serverID := uuid.NewString()
	a.serverEnvironment = testServerParents{serverID: "production"}.lookup
	targets := make([]ZoneTarget, 100)
	for i := range targets {
		targets[i] = ZoneTarget{ServerID: serverID, ZoneID: fmt.Sprintf("zone-%d.example.", i)}
	}
	for i := range 11 {
		if err := a.EnsureEnvironmentGrant(ctx, User(fmt.Sprintf("reader-%d", i)), RelationViewer, "production", targets); err != nil {
			t.Fatal(err)
		}
	}
	grants, err := a.ReadEnvironmentGrants(ctx, "production")
	if err != nil || len(grants) != 11 {
		t.Fatalf("ReadEnvironmentGrants() = %d principals, %v; want 11 principals", len(grants), err)
	}
	for principal, roles := range grants {
		if got := len(roles[RelationViewer]); got != len(targets) {
			t.Fatalf("%v has %d targets; want %d", principal, got, len(targets))
		}
	}
	if err := a.DeleteEnvironmentGrant(ctx, User("reader-0"), RelationViewer, "production", targets); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ReadEnvironmentGrants(ctx, "production")
	if err != nil || len(grants) != 10 || grants[User("reader-0")] != nil {
		t.Fatalf("remaining scoped grants = %d principals, %v; want 10 principals without reader-0", len(grants), err)
	}
}

func TestZoneGrantCleanupRespectsAtomicWriteBudget(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupted=%t", interrupted), func(t *testing.T) {
			a, close := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(close)
			assertZoneGrantCleanup(t, a, interrupted)
		})
	}
}

func assertMaximumGroupReplacement(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	previous := make([]Principal, maxGroupMembers)
	next := make([]Principal, maxGroupMembers)
	for i := range previous {
		previous[i], next[i] = User(fmt.Sprintf("previous-%d", i)), User(fmt.Sprintf("next-%d", i))
	}
	ctx := t.Context()
	if err := a.ReplaceGroupMembers(ctx, "large-group", activeGroupMembers(previous...)); err != nil {
		t.Fatal(err)
	}
	if err := a.ReplaceGroupMembers(ctx, "large-group", activeGroupMembers(next...)); err != nil {
		t.Fatalf("maximum atomic replacement: %v", err)
	}
	members, err := a.ListGroupMembers(ctx, "large-group")
	if err != nil || len(members) != len(next) {
		t.Fatalf("members=%d, error=%v", len(members), err)
	}
	for _, member := range members {
		if len(member.ID) < 5 || member.ID[:5] != "next-" {
			t.Fatal("old group member survived replacement")
		}
	}
}

func TestAtomicRelationshipBudgetSupportsFullSelectedZoneAndCredentialReplacement(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	assertFullSelectedZoneReplacement(t, a)
}

func assertFullSelectedZoneReplacement(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	parents := useTestServerParents(a)
	parents["primary"] = "production"
	oldTargets, newTargets := make([]ZoneTarget, 100), make([]ZoneTarget, 100)
	for i := range oldTargets {
		oldTargets[i] = ZoneTarget{ServerID: "primary", ZoneID: fmt.Sprintf("old-%d.example.", i)}
		newTargets[i] = ZoneTarget{ServerID: "primary", ZoneID: fmt.Sprintf("new-%d.example.", i)}
	}
	if err := a.EnsureEnvironmentGrant(ctx, User("reader"), RelationViewer, "production", oldTargets); err != nil {
		t.Fatal(err)
	}
	if err := a.ReplaceGrant(ctx, User("reader"), RelationViewer, RelationViewer, "production", oldTargets, newTargets); err != nil {
		t.Fatalf("full zone replacement: %v", err)
	}
	if err := a.ReplaceGrant(ctx, User("reader"), RelationViewer, RelationOperator, "production", newTargets, nil); err != nil {
		t.Fatalf("full selected-zone to environment replacement: %v", err)
	}
	if err := a.ReplaceGrant(ctx, User("reader"), RelationOperator, RelationViewer, "production", nil, newTargets); err != nil {
		t.Fatalf("environment to full selected-zone replacement: %v", err)
	}
	zoneGrants, err := a.ListPrincipalScopedGrants(ctx, User("reader"), "production")
	if err != nil || len(zoneGrants) != len(newTargets) {
		t.Fatalf("zone grants=%d, error=%v, want %d", len(zoneGrants), err, len(newTargets))
	}
}
