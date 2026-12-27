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

func TestRoleDiscoveryRespectsParentCredentialCeilings(t *testing.T) {
	user := User(uuid.New())
	token := user
	token.CredentialID = uuid.New()
	if RelationOwner.NeedsResourcePaths(token, ResourceEnvironment) ||
		RelationAdmin.NeedsResourcePaths(user, ResourceEnvironment) || RelationAdmin.NeedsResourcePaths(token, ResourceParent) {
		t.Fatal("management role already covers the requested scope")
	}
	if !RelationAdmin.NeedsResourcePaths(token, ResourceEnvironment) ||
		!RelationViewer.NeedsResourcePaths(user, ResourceParent) || !Relation("").NeedsResourcePaths(user, ResourceEnvironment) {
		t.Fatal("list would omit narrower roles or credential limits")
	}
}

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
	if err != nil || !maps.Equal(paths, map[Resource]Relation{environment: RelationViewer, Parent(staging, testParent(primary)): RelationViewer}) {
		t.Fatalf("catalog discovery = %+v, %v", paths, err)
	}
	role, err := a.ResourceRole(discovery, credential, environment)
	if err != nil || role != RelationViewer || reads != 1 {
		t.Fatalf("role = %v, error = %v, credential reads = %d", role, err, reads)
	}
	if err := authorizer.Authorize(discovery, credential, RelationViewer, Environment(production)); err != nil || reads != 2 {
		t.Fatalf("environment authorization = %v, credential reads = %d", err, reads)
	}
	target := ResourceTarget{Parent: testParent(primary), ItemID: "example."}
	if err := authorizer.Authorize(discovery, credential, RelationOperator, Item(staging, target)); err != nil || reads != 3 {
		t.Fatalf("item authorization = %v, credential reads = %d", err, reads)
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
	if err := a.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	target := ResourceTarget{Parent: testParent(primary), ItemID: "selected/item"}
	if err := a.ChangeEnvironmentGrant(ctx, group, "", RelationAdmin, production, nil, []ResourceTarget{target}); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationOperator, production, nil, []ResourceTarget{target}); err != nil {
		t.Fatal(err)
	}
	item := Item(production, target)
	want := map[Resource]Relation{item: RelationAdmin}
	roles, err := a.ListEnvironmentPaths(ctx, user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("discovery = %+v, %v; want %+v", roles, err, want)
	}

	user.CredentialID = uuid.New()
	ceiling := []db.CredentialGrant{
		testCredentialGrant(production, target.Parent.ID, target.ItemID, RelationViewer),
	}
	want[item] = RelationViewer
	roles, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, user, ceiling), user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("credential discovery = %+v, %v; want %+v", roles, err, want)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user.Identity(), "", RelationOwner, production, nil, nil); err != nil {
		t.Fatal(err)
	}
	ceiling = append(ceiling, testCredentialGrant(production, target.Parent.ID, "", RelationOwner))
	want[item] = RelationOwner
	want[Parent(production, target.Parent)] = RelationOwner
	roles, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, user, ceiling), user, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("overlapping scopes = %+v, %v; want inherited parent owner on the exact item", roles, err)
	}
}

func TestBoundItemRoleCombinesInheritedAndExactItemGrants(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	user := User(testID("holder"))
	environment := Environment(uuid.New())
	target := ResourceTarget{Parent: testParent(testID("primary")), ItemID: "item/one"}
	sibling := ResourceTarget{Parent: target.Parent, ItemID: "other/item"}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationViewer, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationAdmin, environment.EnvironmentID, nil, []ResourceTarget{target}); err != nil {
		t.Fatal(err)
	}
	viewerItem, adminItem := Item(environment.EnvironmentID, sibling), Item(environment.EnvironmentID, target)
	operators, err := a.ResourceRoles(ctx, user, []Resource{adminItem, viewerItem}, RelationOperator)
	if err != nil || operators[adminItem] != RelationOperator || operators[viewerItem] != "" {
		t.Fatalf("operator permission from exact admin grant = %v, %v", operators, err)
	}
	// This catalog needs more than 50 role checks.
	resources := append(slices.Repeat([]Resource{viewerItem}, 12), adminItem)
	roles, err := a.ResourceRoles(ctx, user, resources)
	if err != nil || roles[viewerItem] != RelationViewer || roles[adminItem] != RelationAdmin || len(roles) != 2 {
		t.Fatalf("item roles in the large batch = %+v, %v; want viewer and admin", roles, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, user, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(ctx, user, Item(environment.EnvironmentID, target)); err != nil || role != RelationOwner {
		t.Fatalf("environment owner item role = %q, %v; want owner", role, err)
	}
}

func TestScopedDiscoveryMatchesTheCurrentGroupRoleAndCredentialCeiling(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, primary, secondary := uuid.New(), uuid.New(), uuid.New()
	credential := User(testID("holder"))
	group := Group(uuid.New())
	if err := a.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(credential)); err != nil {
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
		Parent(production, testParent(primary)):   RelationOperator,
		Parent(production, testParent(secondary)): RelationViewer,
	}
	roles, err := a.ListEnvironmentPaths(admitted, credential, production)
	if err != nil || !maps.Equal(roles, want) {
		t.Fatalf("parent discovery = %+v, %v; want %+v", roles, err, want)
	}
	if err := a.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	if roles, err := a.ListEnvironmentPaths(admitted, credential, uuid.Nil); err != nil || len(roles) != 0 {
		t.Fatalf("parent discovery survived revoked group access: %+v, %v", roles, err)
	}
}

func TestScopedDiscoveryRetainsExactPrincipalAndInheritedCredentialItemScopes(t *testing.T) {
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
				if err := a.ReplaceGroupMembers(ctx, test.grantee.ID, activeGroupMembers(test.principal)); err != nil {
					t.Fatal(err)
				}
			}
			primary, secondary := uuid.New(), uuid.New()
			targets := []ResourceTarget{{Parent: testParent(primary), ItemID: "item/one"}, {Parent: testParent(secondary), ItemID: "item/two"}}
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
				t.Fatalf("item discovery = %+v, %v; want both independent exact scopes", grants, err)
			}
			for _, target := range targets {
				if role := grants[Item(environmentID, target)]; role != RelationOperator {
					t.Fatalf("discovered role = %q; want exact %+v at operator", role, target)
				}
			}
			roles, err := a.ResourceRoles(ctx, principal, []Resource{Environment(environmentID)})
			if err != nil || len(roles) != 0 {
				t.Fatalf("item scopes manufactured environment roles: %+v, %v", roles, err)
			}
			for _, resource := range []Resource{Environment(environmentID), Parent(environmentID, testParent(primary)), Parent(environmentID, testParent(secondary))} {
				if role, err := a.ResourceRole(ctx, principal, resource, RelationViewer); err != nil || role != "" {
					t.Fatalf("item scope manufactured authority on %+v: %q, %v", resource, role, err)
				}
			}
			for _, target := range []ResourceTarget{{Parent: testParent(primary), ItemID: "item/two"}, {Parent: testParent(secondary), ItemID: "item/one"}} {
				if role, err := a.ResourceRole(ctx, principal, Item(environmentID, target), RelationViewer); err != nil || role != "" {
					t.Fatalf("item scope reached sibling %+v: %q, %v", target, role, err)
				}
			}
			if test.grantee.Kind == PrincipalGroup {
				if err := a.ReplaceGroupMembers(ctx, test.grantee.ID, nil); err != nil {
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

func TestScopedDiscoveryParentCeilingKeepsOnlyOwnersExactItems(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	production, primary := uuid.New(), uuid.New()

	owner := User(testID("holder"))
	target := ResourceTarget{Parent: testParent(primary), ItemID: "item/one"}
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationAdmin, production, nil, []ResourceTarget{target}); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	scopes := []db.CredentialGrant{testCredentialGrant(production, primary, "", RelationOperator)}
	grants, err := a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || len(grants) != 1 || grants[Item(production, target)] != RelationOperator {
		t.Fatalf("parent ceiling and item-only owner discovery = %+v, %v; want only owner's exact item at operator", grants, err)
	}
	if role, err := a.ResourceRole(admitTestCredential(t, ctx, credential, scopes), credential, Item(production, ResourceTarget{Parent: testParent(primary), ItemID: "other/item"}), RelationViewer); err != nil || role != "" {
		t.Fatalf("parent ceiling expanded owner access to sibling item: %q, %v", role, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationAdmin, "", production, []ResourceTarget{target}, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || len(grants) != 0 {
		t.Fatalf("parent ceiling retained revoked owner item: %+v, %v", grants, err)
	}
}

func TestScopedDiscoveryUnionsCredentialParentAndItemScopes(t *testing.T) {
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
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationAdmin, production, nil, []ResourceTarget{{Parent: testParent(unselected), ItemID: "item/one"}}); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	scopes := []db.CredentialGrant{
		testCredentialGrant(production, primary, "", RelationOperator),
		testCredentialGrant(production, secondary, "item/one", RelationViewer),
		testCredentialGrant(staging, staged, "", RelationOwner),
	}
	grants, err := a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, uuid.Nil)
	if err != nil || !maps.Equal(grants, map[Resource]Relation{
		Parent(production, testParent(primary)):                                             RelationViewer,
		Item(production, ResourceTarget{Parent: testParent(secondary), ItemID: "item/one"}): RelationViewer,
		Parent(staging, testParent(staged)):                                                 RelationViewer,
	}) {
		t.Fatalf("combined scope discovery = %+v, %v", grants, err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, production)
	if err != nil || !maps.Equal(grants, map[Resource]Relation{
		Parent(production, testParent(primary)):                                             RelationOperator,
		Item(production, ResourceTarget{Parent: testParent(secondary), ItemID: "item/one"}): RelationViewer,
	}) {
		t.Fatalf("filtered combined scope discovery = %+v, %v", grants, err)
	}
	for _, target := range []ResourceTarget{{Parent: testParent(secondary), ItemID: "other/item"}, {Parent: testParent(unselected), ItemID: "item/one"}} {
		if role, err := a.ResourceRole(admitTestCredential(t, ctx, credential, scopes), credential, Item(production, target), RelationViewer); err != nil || role != "" {
			t.Fatalf("combined scopes reached unselected item %+v: %q, %v", target, role, err)
		}
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOwner, "", production, nil, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, scopes), credential, uuid.Nil)
	if err != nil || len(grants) != 1 || grants[Parent(staging, testParent(staged))] != RelationViewer {
		t.Fatalf("combined scopes retained revoked environment: %+v, %v", grants, err)
	}
}
