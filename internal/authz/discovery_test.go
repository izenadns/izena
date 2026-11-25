package authz

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestDiscoveryUsesOneCredentialScopeWithoutCachingActionChecks(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, staging := uuid.New(), uuid.New()
	primary := uuid.New()
	ownerID := uuid.New()
	user := User(ownerID)
	for _, id := range []uuid.UUID{production, staging} {
		if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationAdmin, id, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	credential := user
	tokenID := uuid.New()
	credential.CredentialID = tokenID
	reads := 0
	revoked := false
	grants := []db.CredentialGrant{
		testCredentialGrant(production, uuid.Nil, "", RelationViewer),
		testCredentialGrant(staging, primary, "", RelationOperator),
	}
	loadCredential := func(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
		reads++
		if revoked || id != tokenID {
			return db.APITokenRecord{}, db.ErrAPITokenNotFound
		}
		return db.APITokenRecord{ID: id, UserID: ownerID, Grants: grants}, nil
	}
	authorizer, err := NewRequestAuthorizer(a.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, loadCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ListEnvironmentPaths(ctx, credential, uuid.Nil); !errors.Is(err, ErrAuthorizationStore) || reads != 0 {
		t.Fatalf("unadmitted discovery = %v, credential reads = %d", err, reads)
	}
	discovery, err := authorizer.Admit(ctx, credential)
	if err != nil {
		t.Fatal(err)
	}
	other := credential
	other.CredentialID = uuid.New()
	if _, err := a.ResourceRole(discovery, other, Environment(production), RelationViewer); !errors.Is(err, ErrAuthorizationStore) || reads != 1 {
		t.Fatalf("check with another credential's admission = %v, credential reads = %d", err, reads)
	}
	environment := Environment(production)
	paths, err := a.ListEnvironmentPaths(discovery, credential, uuid.Nil)
	if err != nil || !maps.Equal(paths, map[Resource]Relation{environment: RelationViewer, Server(staging, primary): RelationViewer}) {
		t.Fatalf("catalog discovery = %+v, %v", paths, err)
	}
	role, err := a.ResourceRole(discovery, credential, environment)
	if err != nil || role != RelationViewer || reads != 1 {
		t.Fatalf("role = %v, error = %v, credential reads = %d", role, err, reads)
	}
	if err := authorizer.Authorize(discovery, credential, RelationViewer, Environment(production)); err != nil || reads != 2 {
		t.Fatalf("environment authorization = %v, credential reads = %d", err, reads)
	}
	target := ZoneTarget{ServerID: primary, ZoneID: "example."}
	if err := authorizer.Authorize(discovery, credential, RelationOperator, Zone(staging, target)); err != nil || reads != 3 {
		t.Fatalf("zone authorization = %v, credential reads = %d", err, reads)
	}
	revoked = true
	err = authorizer.Authorize(discovery, credential, RelationViewer, Environment(production))
	if !errors.Is(err, ErrForbidden) || reads != 4 {
		t.Fatalf("action used stale scope: error = %v, credential reads = %d", err, reads)
	}
}

func TestScopedDiscoveryMergesDirectAndGroupGrantsAtCredentialCeiling(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, primary := uuid.New(), uuid.New()
	user, group := User(testID("holder")), Group(uuid.New())
	if err := a.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	target := ZoneTarget{ServerID: primary, ZoneID: "selected.example."}
	if err := a.ChangeEnvironmentGrant(ctx, group, "", RelationAdmin, production, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationOperator, production, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	zone := Zone(production, target)
	want := map[Resource]Relation{zone: RelationAdmin}
	roles, err := a.ListEnvironmentPaths(ctx, user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("discovery = %+v, %v; want %+v", roles, err, want)
	}

	user.CredentialID = uuid.New()
	ceiling := []db.CredentialGrant{
		testCredentialGrant(production, target.ServerID, target.ZoneID, RelationViewer),
	}
	want[zone] = RelationViewer
	roles, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, user, ceiling), user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("credential discovery = %+v, %v; want %+v", roles, err, want)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user.Identity(), "", RelationOwner, production, nil, nil); err != nil {
		t.Fatal(err)
	}
	ceiling = append(ceiling, testCredentialGrant(production, target.ServerID, "", RelationOwner))
	want[zone] = RelationOwner
	want[Server(production, target.ServerID)] = RelationOwner
	roles, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, user, ceiling), user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("overlapping scopes = %+v, %v; want inherited server owner on the exact zone", roles, err)
	}
}

func TestBoundZoneRoleCombinesInheritedAndExactZoneGrants(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	user := User(testID("holder"))
	environment := Environment(uuid.New())
	target := ZoneTarget{ServerID: testID("primary"), ZoneID: "one.example."}
	sibling := ZoneTarget{ServerID: target.ServerID, ZoneID: "other.example."}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationViewer, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationAdmin, environment.EnvironmentID, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	viewerZone, adminZone := Zone(environment.EnvironmentID, sibling), Zone(environment.EnvironmentID, target)
	// This catalog needs more than 50 role checks.
	resources := append(slices.Repeat([]Resource{viewerZone}, 12), adminZone)
	roles, err := a.ResourceRoles(ctx, user, resources)
	if err != nil || roles[viewerZone] != RelationViewer || roles[adminZone] != RelationAdmin || len(roles) != 2 {
		t.Fatalf("zone roles in the large batch = %+v, %v; want viewer and admin", roles, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(ctx, user, Zone(environment.EnvironmentID, target)); err != nil || role != RelationOwner {
		t.Fatalf("environment owner zone role = %q, %v; want owner", role, err)
	}
}

func TestScopedDiscoveryMatchesTheCurrentGroupRoleAndCredentialCeiling(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, primary, secondary := uuid.New(), uuid.New(), uuid.New()
	credential := User(testID("holder"))
	group := Group(uuid.New())
	if err := a.replaceTestGroupMembers(ctx, group.ID, activeGroupMembers(credential)); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, group, "", RelationOperator, production, nil, nil); err != nil {
		t.Fatal(err)
	}
	credential.CredentialID = uuid.New()
	admitted := admitTestCredential(t, ctx, credential, []db.CredentialGrant{
		testCredentialGrant(production, primary, "", RelationAdmin),
		testCredentialGrant(production, secondary, "", RelationViewer),
	})
	want := map[Resource]Relation{
		Server(production, primary):   RelationOperator,
		Server(production, secondary): RelationViewer,
	}
	roles, err := a.ListEnvironmentPaths(admitted, credential, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("server discovery = %+v, %v; want %+v", roles, err, want)
	}
	if err := a.replaceTestGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	if roles, err := a.ListEnvironmentPaths(admitted, credential, uuid.Nil); err != nil || len(roles) != 0 {
		t.Fatalf("server discovery survived revoked group access: %+v, %v", roles, err)
	}
}

func TestScopedDiscoveryRetainsExactPrincipalAndInheritedCredentialZoneScopes(t *testing.T) {
	environmentID := uuid.New()
	for _, test := range []struct {
		name      string
		principal Principal
		grantee   Principal
		inherited bool
	}{
		{name: "service account", principal: ServiceAccount(testID("reader")), grantee: ServiceAccount(testID("reader"))},
		{name: "inherited group credential", principal: User(testID("reader")), grantee: Group(uuid.New()), inherited: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := newTestAdapter(t, activeTestPrincipals{})
			ctx := t.Context()

			if test.grantee.Kind == PrincipalGroup {
				if err := a.replaceTestGroupMembers(ctx, test.grantee.ID, activeGroupMembers(test.principal)); err != nil {
					t.Fatal(err)
				}
			}
			primary, secondary := uuid.New(), uuid.New()
			targets := []ZoneTarget{{ServerID: primary, ZoneID: "one.example."}, {ServerID: secondary, ZoneID: "two.example."}}
			if err := a.ChangeEnvironmentGrant(ctx, test.grantee, "", RelationOperator, environmentID, nil, targets); err != nil {
				t.Fatal(err)
			}
			principal := test.principal
			if test.inherited {
				principal.CredentialID = uuid.New()
				ctx = admitTestCredential(t, ctx, principal, nil)
			}
			grants, err := a.ListEnvironmentPaths(ctx, principal, environmentID)
			if err != nil || len(grants) != len(targets) {
				t.Fatalf("zone discovery = %+v, %v; want both independent exact scopes", grants, err)
			}
			for _, target := range targets {
				if role := grants[Zone(environmentID, target)]; role != RelationOperator {
					t.Fatalf("discovered role = %q; want exact %+v at operator", role, target)
				}
			}
			roles, err := a.ResourceRoles(ctx, principal, []Resource{Environment(environmentID)})
			if err != nil || len(roles) != 0 {
				t.Fatalf("zone scopes manufactured environment roles: %+v, %v", roles, err)
			}
			for _, resource := range []Resource{Environment(environmentID), Server(environmentID, primary), Server(environmentID, secondary)} {
				if role, err := a.ResourceRole(ctx, principal, resource, RelationViewer); err != nil || role != "" {
					t.Fatalf("zone scope manufactured authority on %+v: %q, %v", resource, role, err)
				}
			}
			for _, target := range []ZoneTarget{{ServerID: primary, ZoneID: "two.example."}, {ServerID: secondary, ZoneID: "one.example."}} {
				if role, err := a.ResourceRole(ctx, principal, Zone(environmentID, target), RelationViewer); err != nil || role != "" {
					t.Fatalf("zone scope reached sibling %+v: %q, %v", target, role, err)
				}
			}
			if test.grantee.Kind == PrincipalGroup {
				if err := a.replaceTestGroupMembers(ctx, test.grantee.ID, nil); err != nil {
					t.Fatal(err)
				}
			} else if err := a.ChangeEnvironmentGrant(ctx, test.grantee, RelationOperator, "", environmentID, targets, nil); err != nil {
				t.Fatal(err)
			}
			grants, err = a.ListEnvironmentPaths(ctx, principal, environmentID)
			if err != nil || len(grants) != 0 {
				t.Fatalf("discovery retained revoked scopes: %+v, %v", grants, err)
			}
		})
	}
}

func TestScopedDiscoveryServerCeilingKeepsOnlyOwnersExactZones(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, primary := uuid.New(), uuid.New()

	owner := User(testID("holder"))
	target := ZoneTarget{ServerID: primary, ZoneID: "one.example."}
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationAdmin, production, nil, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	scopes := []db.CredentialGrant{testCredentialGrant(production, primary, "", RelationOperator)}
	grants, err := a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || len(grants) != 1 || grants[Zone(production, target)] != RelationOperator {
		t.Fatalf("server ceiling and zone-only owner discovery = %+v, %v; want only owner's exact zone at operator", grants, err)
	}
	if role, err := a.ResourceRole(admitTestCredential(t, ctx, credential, scopes), credential, Zone(production, ZoneTarget{ServerID: primary, ZoneID: "other.example."}), RelationViewer); err != nil || role != "" {
		t.Fatalf("server ceiling expanded owner access to sibling zone: %q, %v", role, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationAdmin, "", production, []ZoneTarget{target}, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || len(grants) != 0 {
		t.Fatalf("server ceiling retained revoked owner zone: %+v, %v", grants, err)
	}
}

func TestScopedDiscoveryUnionsCredentialServerAndZoneScopes(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, staging := uuid.New(), uuid.New()
	primary, secondary, staged, unselected := uuid.New(), uuid.New(), uuid.New(), uuid.New()

	owner := User(testID("holder"))
	for _, id := range []uuid.UUID{production, staging} {
		if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOwner, id, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationAdmin, production, nil, []ZoneTarget{{ServerID: unselected, ZoneID: "one.example."}}); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	scopes := []db.CredentialGrant{
		testCredentialGrant(production, primary, "", RelationOperator),
		testCredentialGrant(production, secondary, "one.example.", RelationViewer),
		testCredentialGrant(staging, staged, "", RelationOwner),
	}
	grants, err := a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, uuid.Nil)
	if err != nil || !maps.Equal(grants, map[Resource]Relation{
		Server(production, primary): RelationViewer,
		Zone(production, ZoneTarget{ServerID: secondary, ZoneID: "one.example."}): RelationViewer,
		Server(staging, staged): RelationViewer,
	}) {
		t.Fatalf("combined scope discovery = %+v, %v", grants, err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || !maps.Equal(grants, map[Resource]Relation{
		Server(production, primary): RelationOperator,
		Zone(production, ZoneTarget{ServerID: secondary, ZoneID: "one.example."}): RelationViewer,
	}) {
		t.Fatalf("filtered combined scope discovery = %+v, %v", grants, err)
	}
	for _, target := range []ZoneTarget{{ServerID: secondary, ZoneID: "other.example."}, {ServerID: unselected, ZoneID: "one.example."}} {
		if role, err := a.ResourceRole(admitTestCredential(t, ctx, credential, scopes), credential, Zone(production, target), RelationViewer); err != nil || role != "" {
			t.Fatalf("combined scopes reached unselected zone %+v: %q, %v", target, role, err)
		}
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOwner, "", production, nil, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, uuid.Nil)
	if err != nil || len(grants) != 1 || grants[Server(staging, staged)] != RelationViewer {
		t.Fatalf("combined scopes retained revoked environment: %+v, %v", grants, err)
	}
}
