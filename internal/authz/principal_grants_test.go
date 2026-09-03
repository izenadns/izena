package authz

import (
	"context"
	"slices"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	openfgaserver "github.com/openfga/openfga/pkg/server"
)

type principalGrantDeleteRecorder struct {
	*openfgaserver.Server
	batchSizes []int
}

func (r *principalGrantDeleteRecorder) Write(ctx context.Context, request *openfgav1.WriteRequest) (*openfgav1.WriteResponse, error) {
	r.batchSizes = append(r.batchSizes, len(request.GetDeletes().GetTupleKeys()))
	return r.Server.Write(ctx, request)
}

func TestPrincipalGrantCleanupPreservesOtherPrincipals(t *testing.T) {
	for _, principal := range []Principal{User("user-1"), Group("group-1"), ServiceAccount("account-1")} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
			defer cleanup()
			ctx := t.Context()
			environment := Environment("environment-1")
			target := ZoneTarget{ServerID: "server-1", ZoneID: "example."}
			other := User("other-user")
			for _, subject := range []Principal{principal, other} {
				if err := adapter.Ensure(ctx, subject, RelationViewer, environment); err != nil {
					t.Fatal(err)
				}
				if err := adapter.EnsureEnvironmentGrant(ctx, subject, RelationOperator, environment.ID, []ZoneTarget{target}); err != nil {
					t.Fatal(err)
				}
				if err := adapter.Ensure(ctx, subject, RelationAdmin, System("global")); err != nil {
					t.Fatal(err)
				}
			}
			groupID := "group-memberships"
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
			grants, err := readPrincipalGrants(ctx, adapter, principal)
			if err != nil || len(grants) != 2 {
				t.Fatalf("read grants = %v, %v", grants, err)
			}
			recorder := &principalGrantDeleteRecorder{Server: adapter.server.(*openfgaserver.Server)}
			adapter.server = recorder
			for range 2 {
				if err := adapter.DeletePrincipalGrants(ctx, principal); err != nil {
					t.Fatal(err)
				}
			}
			size := 3
			if principal.Kind == PrincipalUser || principal.Kind == PrincipalGroup {
				size++
			}
			if !slices.Equal(recorder.batchSizes, []int{size}) {
				t.Fatalf("delete batches = %v, want no write when retry finds an empty set", recorder.batchSizes)
			}
			remaining, err := readPrincipalGrants(ctx, adapter, principal)
			if err != nil || len(remaining) != 0 {
				t.Fatalf("remaining grants = %v, %v", remaining, err)
			}
			if admin, err := adapter.IsGlobalAdmin(ctx, principal); err != nil || admin {
				t.Fatalf("administrator after cleanup = %v, %v", admin, err)
			}
			retained, err := readPrincipalGrants(ctx, adapter, other)
			if err != nil || len(retained) != 2 {
				t.Fatalf("other principal's grants = %v, %v", retained, err)
			}
			if admin, err := adapter.IsGlobalAdmin(ctx, other); err != nil || !admin {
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
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := t.Context()
	owner := User("owner")
	target := ZoneTarget{ServerID: "server-1", ZoneID: "example."}
	for _, id := range []string{"production", "staging"} {
		if err := adapter.Ensure(ctx, owner, RelationOwner, Environment(id)); err != nil {
			t.Fatal(err)
		}
		if err := adapter.EnsureEnvironmentGrant(ctx, owner, RelationOperator, id, []ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
	}
	recorder := &principalGrantDeleteRecorder{Server: adapter.server.(*openfgaserver.Server)}
	adapter.server = recorder
	for _, wantRemoved := range []bool{true, false} {
		if removed, err := adapter.DeleteEnvironmentGrants(ctx, "production"); err != nil || removed != wantRemoved {
			t.Fatalf("DeleteEnvironmentGrants() = %t, %v", removed, err)
		}
	}
	grants, err := readPrincipalGrants(ctx, adapter, owner)
	if err != nil || len(grants) != 2 || grants[0].Resource != Environment("staging") || grants[1].EnvironmentID != "staging" {
		t.Fatalf("remaining grants = %v, %v", grants, err)
	}
}

func readPrincipalGrants(ctx context.Context, a *RelationshipAdapter, principal Principal) ([]Relationship, error) {
	memberships, err := readTestMemberships(ctx, a, principal)
	if err != nil {
		return nil, err
	}
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	zones, err := a.readDirectZoneRelationships(ctx, "", user)
	if err != nil {
		return nil, err
	}
	return append(memberships, zones...), nil
}
