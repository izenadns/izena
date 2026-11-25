package authz

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestValidateCredentialGrantsChecksLiveRolesAndServerBindings(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	ownerID := uuid.New()
	owner := User(ownerID)
	environmentID, serverID := uuid.New(), uuid.New()
	first := ZoneTarget{ServerID: serverID, ZoneID: "one.example."}
	second := ZoneTarget{ServerID: serverID, ZoneID: "two.example."}
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, environmentID, nil, []ZoneTarget{first, second}); err != nil {
		t.Fatal(err)
	}
	parents := map[uuid.UUID]uuid.UUID{serverID: environmentID}
	grants := []db.CredentialGrant{
		testCredentialGrant(environmentID, serverID, first.ZoneID, RelationViewer),
		testCredentialGrant(environmentID, serverID, second.ZoneID, RelationOperator),
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); err != nil {
		t.Fatalf("matching grants = %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOperator, "", environmentID, []ZoneTarget{second}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked zone allowed a new credential ceiling: %v", err)
	}
	for _, zone := range []string{" ", strings.Repeat("x", 256), "zone\nexample."} {
		invalid := testCredentialGrant(environmentID, serverID, zone, RelationViewer)
		if _, err := CredentialGrantServers([]db.CredentialGrant{invalid}); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Fatalf("invalid zone error = %v", err)
		}
	}
	credential := owner
	credential.CredentialID = uuid.New()
	if _, err := contextWithCredential(ctx, credential, []db.CredentialGrant{{Role: string(RelationViewer)}}, false); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("invalid stored environment identifier = %v, want authorization store error", err)
	}
	parents[serverID] = uuid.New()
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); !errors.Is(err, ErrInvalidCredentialGrant) {
		t.Fatalf("rebound server allowed the old scope: %v", err)
	}

	t.Run("supports the maximum scope count and zone length", func(t *testing.T) {
		if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		otherServer := uuid.New()
		parents[serverID], parents[otherServer] = environmentID, environmentID
		proposed := []db.CredentialGrant{
			testCredentialGrant(environmentID, serverID, "", RelationViewer),
			testCredentialGrant(environmentID, otherServer, "", RelationViewer),
		}
		for i := range 98 {
			zone := fmt.Sprintf("%s%02d.", strings.Repeat("🌐", 252), i)
			proposed = append(proposed, testCredentialGrant(environmentID, serverID, zone, RelationOperator))
		}
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed, parents); err != nil {
			t.Fatalf("valid scopes at the 100-grant limit were rejected: %v", err)
		}
		principal := owner
		principal.CredentialID = uuid.New()
		admitted := admitTestCredential(t, ctx, principal, proposed)
		target := ZoneTarget{ServerID: serverID, ZoneID: *proposed[len(proposed)-1].ZoneID}
		if role, err := a.ResourceRole(admitted, principal, Zone(environmentID, target)); err != nil || role != RelationOperator {
			t.Fatalf("zone role at the 100-grant ceiling = %s, %v; want operator", role, err)
		}
		delete(parents, otherServer)
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed, parents); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Fatalf("unbound server scope = %v, want invalid grant", err)
		}
	})
}

func testCredentialGrant(environmentID, serverID uuid.UUID, zoneID string, role Relation) db.CredentialGrant {
	grant := db.CredentialGrant{EnvironmentID: environmentID, Role: string(role)}
	if serverID != uuid.Nil {
		grant.ServerID = &serverID
	}
	if zoneID != "" {
		grant.ZoneID = &zoneID
	}
	return grant
}

func admitTestCredential(t *testing.T, ctx context.Context, principal Principal, grants []db.CredentialGrant) context.Context {
	t.Helper()
	admitted, err := contextWithCredential(ctx, principal, append([]db.CredentialGrant{}, grants...), false)
	if err != nil {
		t.Fatal(err)
	}
	return admitted
}

func TestUnscopedPersonalCredentialInheritsResourceAccessWithoutSystemPermissions(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	owner := User(testID("owner"))
	environment := Environment(uuid.New())
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	admitted := admitTestCredential(t, ctx, credential, nil)
	assertOperator := func(want bool) {
		t.Helper()
		roles, err := a.ResourceRoles(admitted, credential, []Resource{environment})
		if err != nil || (roles[environment] == RelationOperator) != want || (!want && len(roles) != 0) {
			t.Fatalf("credential roles = %v, %v; want operator = %t", roles, err, want)
		}
	}
	assertOperator(true)
	if grants, err := a.ListEnvironmentPaths(admitted, credential, environment.EnvironmentID); err != nil || len(grants) != 0 {
		t.Fatalf("environment role projected as selected grants: %v, %v", grants, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOperator, "", environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertOperator(false)
	if err := a.EnsureGlobalAdministrator(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(admitted, credential, System(), RelationAdmin); err != nil || role != "" {
		t.Fatalf("personal credential inherited system administration: %q, %v", role, err)
	}
}

func TestServerCredentialMatchesSelectedTargets(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	owner := User(testID("server-scope-owner"))
	environment := Environment(uuid.New())
	serverA, serverB, unselected := uuid.New(), uuid.New(), uuid.New()
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	grants := []db.CredentialGrant{
		testCredentialGrant(environment.EnvironmentID, serverA, "", RelationOperator),
		testCredentialGrant(environment.EnvironmentID, serverB, "", RelationViewer),
		testCredentialGrant(environment.EnvironmentID, serverB, "example.test.", RelationViewer),
	}
	admitted := admitTestCredential(t, ctx, credential, grants)
	resources := []Resource{environment}
	want := make(map[Resource]Relation)
	for _, id := range []uuid.UUID{serverA, serverB, unselected} {
		server := Server(environment.EnvironmentID, id)
		zone := Zone(environment.EnvironmentID, ZoneTarget{ServerID: id, ZoneID: "example.test."})
		resources = append(resources, server, zone)
		switch id {
		case serverA:
			want[server], want[zone] = RelationOperator, RelationOperator
		case serverB:
			want[server], want[zone] = RelationViewer, RelationViewer
		}
	}
	if roles, err := a.ResourceRoles(admitted, credential, resources); err != nil || !maps.Equal(roles, want) {
		t.Fatalf("batched scope roles = %v, %v; want %v", roles, err, want)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOwner, "", environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(admitted, credential, Server(environment.EnvironmentID, serverB), RelationViewer); err != nil || role != "" {
		t.Fatalf("server scope survived owner's lost permissions: %q, %v", role, err)
	}
}
