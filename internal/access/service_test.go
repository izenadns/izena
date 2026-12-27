package access

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
)

func TestEnvironmentGrantRejectsCredentialTargets(t *testing.T) {
	target := authz.ServiceAccount(uuid.New())
	target.CredentialID = uuid.New()
	directory := accessTestDirectoryWithAccount(target.ID)
	relationships := &accessTestRelationships{}
	service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), uuid.New(), target, nil, new(authz.RelationViewer), ScopeEnvironment, nil)
	if !errors.Is(err, ErrInvalid) || relationships.grantWrites != 0 {
		t.Fatal("credential was used as an environment grant target", err)
	}
}

func TestDeleteOwnerRequiresEnvironmentDeletePermission(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	relationships := &accessTestRelationships{grants: []authz.Relationship{{
		Principal: authz.ServiceAccount(accountID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID),
	}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.ServiceAccount(accountID), new(authz.RelationOwner), nil, "", nil)
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("DeleteRole() error = %v, want forbidden", err)
	}
	principal := authz.ServiceAccount(accountID)
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationOwner), ScopeEnvironment, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner creation error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationOwner), ScopeEnvironment, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner promotion error = %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	relationships.ownerRetentionErr = authz.ErrLastOwner
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationOwner), nil, "", nil); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner deletion error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationOwner), new(authz.RelationViewer), ScopeEnvironment, nil); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner demotion error = %v", err)
	}
}

func TestUpdateEmptyOwnerGroupRequiresOwnerAuthority(t *testing.T) {
	environmentID, groupID := uuid.New(), uuid.New()
	relationships := &accessTestRelationships{grants: []authz.Relationship{{
		Principal: authz.Group(groupID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID),
	}}}
	directory := &accessTestDirectory{entries: []db.GrantIdentityRecord{{ID: groupID, Kind: "group", Name: "empty", Active: true}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, directory, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.Group(groupID), new(authz.RelationOwner), new(authz.RelationViewer), ScopeEnvironment, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("admin downgraded an owner grant: %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.Group(groupID), new(authz.RelationOwner), new(authz.RelationViewer), ScopeEnvironment, nil); err != nil {
		t.Fatalf("Update(empty owner group) error = %v, want nil", err)
	}
}

func TestListIdentitiesReadsBoundedDirectoryPageAfterAuthorization(t *testing.T) {
	identityID := uuid.New()
	directory := &accessTestDirectory{
		entries: []db.GrantIdentityRecord{{ID: identityID, Kind: "user", Name: "Admin", Email: "admin@example.test", Active: true}},
		total:   1201,
	}
	service, err := NewService(accessTestAuthorizer{}, &accessTestRelationships{}, directory, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), " admin ", authz.PrincipalUser, 0, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1201 || page.Limit != 50 || page.Offset != 1200 || len(page.Items) != 1 || page.Items[0].ID != identityID || page.Items[0].Kind != "user" || page.Items[0].Email != "admin@example.test" {
		t.Fatalf("directory page = %+v", page)
	}
	if directory.search != "admin" || directory.kind != "user" || directory.limit != 50 || directory.offset != 1200 {
		t.Fatalf("directory request = %q/%q/%d/%d", directory.search, directory.kind, directory.limit, directory.offset)
	}
	service.authorizer = accessTestAuthorizer{deny: true}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), "", "", 50, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("unauthorized directory read = %v", err)
	}
	if directory.reads != 1 {
		t.Fatal("unauthorized request read the directory")
	}
}

type grantRefreshes struct {
	calls       int
	environment uuid.UUID
	targets     []authz.ResourceTarget
}

func (g *grantRefreshes) InvalidateUntrackedItems(_ context.Context, environment uuid.UUID, targets []authz.ResourceTarget) {
	g.calls++
	g.environment = environment
	g.targets = targets
}

func TestScopeReplacementFailurePreservesExistingGrant(t *testing.T) {
	for _, scope := range []Scope{ScopeEnvironment, ScopeSelectedItems} {
		t.Run(string(scope), func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID)
			target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/test"}
			original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}
			var targets []authz.ResourceTarget
			if scope == ScopeSelectedItems {
				targets = []authz.ResourceTarget{target}
			} else {
				original.Resource = authz.Item(environmentID, target)
			}
			unavailable := errors.New("authorization write unavailable")
			relationships := &accessTestRelationships{grants: []authz.Relationship{original}, grantWriteErr: unavailable}
			var refresh grantRefreshes
			service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withParent(environmentID, target.Parent), accessTestLocker{}, accessTestTargetCatalog{ids: []authz.ResourceTarget{target}}, &refresh)
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationViewer), scope, targets)
			if !errors.Is(err, unavailable) {
				t.Fatalf("replacement error = %v, want unavailable", err)
			}
			if refresh.calls != 0 {
				t.Fatal("failed grant triggered an inventory refresh")
			}
			if relationships.grantWrites != 1 || !slices.Equal(relationships.grants, []authz.Relationship{original}) {
				t.Fatalf("failed replacement changed original grant: %+v", relationships.grants)
			}
		})
	}
}

func TestDeleteRoleDoesNotRevokeGrantWhenScopeReadFails(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}
	relationships := &accessTestRelationships{grants: []authz.Relationship{original}}
	unavailable := errors.New("authorization read unavailable")
	relationships.grantReadErr = unavailable
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), nil, "", nil); !errors.Is(err, unavailable) {
		t.Fatalf("delete error = %v, want unavailable", err)
	}
	if relationships.grantWrites != 0 || !slices.Equal(relationships.grants, []authz.Relationship{original}) {
		t.Fatalf("failed scope read revoked original grant: %+v", relationships.grants)
	}
}

func TestGrantMutationsDoNotReadOtherPrincipalsItemGrants(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID)
			target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/selected"}
			unchanged := []authz.Relationship{
				{Principal: authz.Group(uuid.New()), Relation: authz.RelationViewer, Resource: authz.Item(environmentID, target)},
				{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Item(uuid.New(), target)},
			}
			relationships := &accessTestRelationships{grants: slices.Clone(unchanged)}
			if operation != "create" {
				relationships.grants = append(relationships.grants, authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Item(environmentID, target)})
			}
			service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withParent(environmentID, target.Parent), accessTestLocker{}, accessTestTargetCatalog{ids: []authz.ResourceTarget{target}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "create":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedItems, []authz.ResourceTarget{target})
			case "update":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeSelectedItems, []authz.ResourceTarget{target})
			case "delete":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), nil, "", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			expected := slices.Clone(unchanged)
			if operation != "delete" {
				relation := authz.RelationViewer
				if operation == "update" {
					relation = authz.RelationOperator
				}
				expected = append(expected, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Item(environmentID, target)})
			}
			if relationships.readPrincipal != principal || !slices.Equal(relationships.grants, expected) {
				t.Fatalf("principal = %+v, item grants = %+v, want %+v", relationships.readPrincipal, relationships.grants, expected)
			}
		})
	}
}

func TestCreateGrantChecksEnvironmentAfterAuthorizationAndInsideLock(t *testing.T) {
	environmentID := uuid.New()
	actor, principal := authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	relationships := &accessTestRelationships{}
	store := &accessTestDirectory{}
	locker := accessTestLocker{before: func() { store.environmentErr = db.ErrEnvironmentNotFound }}
	service, err := NewService(accessTestAuthorizer{deny: true}, relationships, store, locker, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOwner), ScopeEnvironment, nil); !errors.Is(err, authz.ErrForbidden) || store.environmentReads != 0 {
		t.Fatalf("denied create = %v, environment reads = %d", err, store.environmentReads)
	}
	store.environmentErr = nil
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOwner), ScopeEnvironment, nil); !errors.Is(err, environment.ErrEnvironmentNotFound) {
		t.Fatalf("create after environment deletion = %v, want environment not found", err)
	}
	if relationships.grantWrites != 0 || store.identityReads != 0 {
		t.Fatalf("missing environment caused a grant write or principal lookup")
	}
}

func TestListResolvesEachPrincipalOnceAcrossGrantScopes(t *testing.T) {
	environmentID, sharedID, parentID := uuid.New(), uuid.New(), uuid.New()
	account, team := authz.ServiceAccount(sharedID), authz.Group(sharedID)
	targets := []authz.ResourceTarget{{Parent: testParent(parentID), ItemID: "item/a"}, {Parent: testParent(parentID), ItemID: "item/z"}}
	detached := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/detached"}
	relationships := &accessTestRelationships{grants: []authz.Relationship{
		{Principal: account, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
		{Principal: team, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
	}}
	for _, target := range []authz.ResourceTarget{targets[1], targets[0], detached} {
		relationships.grants = append(relationships.grants, authz.Relationship{
			Principal: account, Relation: authz.RelationOperator, Resource: authz.Item(environmentID, target),
		})
	}
	store := accessTestDirectoryWithAccount(sharedID).withParent(environmentID, testParent(parentID))
	store.entries[0].Active = false
	store.entries = append(store.entries, db.GrantIdentityRecord{ID: sharedID, Kind: "group", Name: "team", Active: true})
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	grants, err := service.List(t.Context(), authz.User(uuid.New()), environmentID)
	if err != nil || len(grants) != 3 || store.identityReads != 1 {
		t.Fatalf("list = %+v, %v; directory reads = %d", grants, err, store.identityReads)
	}
	if len(store.parentBatches) != 1 || !slices.Equal(store.parentBatches[0], []db.ParentRef{testParent(parentID), detached.Parent}) {
		t.Fatalf("registration reads = %v; want one batch of distinct grant parents", store.parentBatches)
	}
	if grants[0].Scope != ScopeEnvironment || grants[1].Scope != ScopeSelectedItems {
		t.Fatalf("broad and scoped grants were not listed separately: %+v", grants)
	}
	for _, grant := range grants {
		if grant.Principal == team && grant.PrincipalName != "team" || grant.Principal == account && grant.PrincipalName != "bot" {
			t.Fatalf("principal name belongs to a different kind: %+v", grant)
		}
		if grant.Scope == ScopeSelectedItems && !slices.Equal(grant.Targets, targets) {
			t.Fatalf("selected targets = %+v, want %+v", grant.Targets, targets)
		}
	}
	store.parents[detached.Parent] = uuid.New()
	if _, err := service.List(t.Context(), authz.User(uuid.New()), environmentID); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("cross-environment grant error = %v, want inconsistent store error", err)
	}
}

func TestEnvironmentGrantConflictsWithExistingSelectedRole(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/test"}
	selected := authz.Relationship{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Item(environmentID, target)}
	current := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}
	relationships := &accessTestRelationships{
		grants: []authz.Relationship{current, selected},
	}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withParent(environmentID, target.Parent), accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range []*authz.Relation{nil, new(authz.RelationViewer)} {
		if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, before, new(authz.RelationOperator), ScopeEnvironment, nil); !errors.Is(err, ErrConflict) {
			t.Fatalf("grant mutation = %v, want ErrConflict", err)
		}
		if relationships.grantWrites != 0 || !slices.Equal(relationships.grants, []authz.Relationship{current, selected}) {
			t.Fatal("conflicting grant changed access")
		}
	}
}

func TestSelectedGrantsAuthorizeBeforeParentLookup(t *testing.T) {
	env, actor, principal := uuid.New(), authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	parent := testParent(uuid.New())
	targets := []authz.ResourceTarget{{Parent: parent, ItemID: "one"}, {Parent: parent, ItemID: "two"}}
	role := authz.RelationViewer
	for _, catalog := range []TargetCatalog{nil, accessTestTargetCatalog{err: errors.New("unexpected target validation")}} {
		store := accessTestDirectoryWithAccount(principal.ID)
		relationships := &accessTestRelationships{}
		authorizer := &accessTestAuthorizer{deny: true}
		service, err := NewService(authorizer, relationships, store, accessTestLocker{}, catalog, nil)
		if err != nil {
			t.Fatal(err)
		}
		grant := func() error {
			_, err := service.ChangeGrant(t.Context(), actor, env, principal, nil, &role, ScopeSelectedItems, targets)
			return err
		}
		if err := grant(); !errors.Is(err, authz.ErrForbidden) || store.environmentReads != 0 || len(store.parentBatches) != 0 {
			t.Fatalf("denied selection = %v, environment reads = %d, parent reads = %v", err, store.environmentReads, store.parentBatches)
		}
		authorizer.deny = false
		if err := grant(); !errors.Is(err, ErrInvalid) || store.environmentReads != 1 || len(store.parentBatches) != 1 || !slices.Equal(store.parentBatches[0], []db.ParentRef{parent}) {
			t.Fatalf("unknown parent = %v, environment reads = %d, parent reads = %v", err, store.environmentReads, store.parentBatches)
		}
		store.withParent(uuid.New(), parent)
		if err := grant(); !errors.Is(err, ErrInvalid) || store.identityReads != 0 || relationships.grantWrites != 0 {
			t.Fatalf("foreign parent = %v, identity reads = %d, writes = %d", err, store.identityReads, relationships.grantWrites)
		}
		store.parents = nil
		relationships.grants = []authz.Relationship{{Principal: principal, Relation: role, Resource: authz.Item(env, targets[0])}}
		if grants, err := service.List(t.Context(), actor, env); err != nil || len(grants) != 0 {
			t.Fatalf("detached parent exposed a grant: %+v, %v", grants, err)
		}
		if _, err := service.ChangeGrant(t.Context(), actor, env, principal, &role, nil, "", nil); !errors.Is(err, ErrNotFound) || relationships.grantWrites != 0 {
			t.Fatalf("detached parent changed access: %v", err)
		}
	}
}

func TestCreateScopedValidatesParentAndItemTogether(t *testing.T) {
	environmentID, accountID, firstParent, secondParent := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	relationships := &accessTestRelationships{}
	live := authz.ResourceTarget{Parent: testParent(firstParent), ItemID: "opaque/item?one"}
	var refresh grantRefreshes
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withParent(environmentID, live.Parent), accessTestLocker{}, accessTestTargetCatalog{ids: []authz.ResourceTarget{live}}, &refresh)
	if err != nil {
		t.Fatal(err)
	}
	principal := authz.ServiceAccount(accountID)
	for _, target := range []authz.ResourceTarget{
		{Parent: live.Parent, ItemID: "missing"},
		{Parent: testParent(secondParent), ItemID: live.ItemID},
		{Parent: db.ParentRef{Kind: "other", ID: firstParent}, ItemID: live.ItemID},
	} {
		_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedItems, []authz.ResourceTarget{target})
		if !errors.Is(err, ErrInvalid) || relationships.grantWrites != 0 {
			t.Fatalf("missing item or wrong parent accepted: %v, %+v", err, relationships.grants)
		}
	}
	grant, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedItems, []authz.ResourceTarget{live})
	if err != nil || len(grant.Targets) != 1 || grant.Targets[0] != live {
		t.Fatalf("live pair not preserved: %+v, %v", grant, err)
	}
	if refresh.calls != 1 || refresh.environment != environmentID || !slices.Equal(refresh.targets, grant.Targets) {
		t.Fatal("expected a refresh only for the granted target")
	}
}

func TestCreateScopedRejectsTargetsChangedDuringValidation(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/live"}
	relationships := &accessTestRelationships{}
	catalog := accessTestTargetCatalog{ids: []authz.ResourceTarget{target}, check: func(context.Context) (bool, error) { return false, nil }}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withParent(environmentID, target.Parent), accessTestLocker{}, catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.ServiceAccount(accountID), nil, new(authz.RelationViewer), ScopeSelectedItems, []authz.ResourceTarget{target})
	if !errors.Is(err, ErrTargetsChanged) || len(relationships.grants) != 0 {
		t.Fatalf("changed target accepted: %v, %+v", err, relationships.grants)
	}
}

func TestUpdateRoleScopedTargetsOneGrantWhenPrincipalHasMultipleRoles(t *testing.T) {
	env, actor, principal := uuid.New(), authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	parent := testParent(uuid.New())
	first := authz.ResourceTarget{Parent: parent, ItemID: "item/one"}
	next := []authz.ResourceTarget{{Parent: parent, ItemID: "item/two"}}
	viewer := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(env)}
	relationships := &accessTestRelationships{grants: []authz.Relationship{
		viewer,
		{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Item(env, first)},
	}}
	store := accessTestDirectoryWithAccount(principal.ID).withParent(env, parent)
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, accessTestTargetCatalog{ids: next}, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := service.ChangeGrant(t.Context(), actor, env, principal, new(authz.RelationOperator), new(authz.RelationAdmin), ScopeSelectedItems, next)
	if err != nil || grant.Role != authz.RelationAdmin || grant.Scope != ScopeSelectedItems || !slices.Equal(grant.Targets, next) {
		t.Fatalf("grant = %+v, %v, want admin on item/two", grant, err)
	}
	if len(store.parentBatches) != 1 || !slices.Equal(store.parentBatches[0], []db.ParentRef{parent}) {
		t.Fatalf("repeated parent lookup after item validation: %v", store.parentBatches)
	}
	expected := []authz.Relationship{viewer, {Principal: principal, Relation: authz.RelationAdmin, Resource: authz.Item(env, next[0])}}
	if !slices.Equal(relationships.grants, expected) {
		t.Fatalf("grants = %+v, want %+v", relationships.grants, expected)
	}

	grant, err = service.ChangeGrant(t.Context(), actor, env, principal, new(authz.RelationAdmin), new(authz.RelationAdmin), ScopeEnvironment, nil)
	if err != nil || grant.Scope != ScopeEnvironment || len(grant.Targets) != 0 {
		t.Fatalf("grant = %+v, %v, want environment admin", grant, err)
	}
	expected[1].Resource = authz.Environment(env)
	if !slices.Equal(relationships.grants, expected) {
		t.Fatalf("grants = %+v, want %+v", relationships.grants, expected)
	}
	listed, err := service.List(t.Context(), actor, env)
	if err != nil || len(listed) != 2 || listed[0].Role != authz.RelationAdmin || listed[1].Role != authz.RelationViewer {
		t.Fatalf("sorted environment grants = %+v, %v", listed, err)
	}
}

func TestGrantMutationsRecheckActorAfterWaitingForLock(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		for _, operation := range []string{"create", "update", "select", "delete"} {
			t.Run(operation+map[bool]string{false: " revoked", true: " disabled"}[disabled], func(t *testing.T) {
				environmentID, actorID, accountID := uuid.New(), uuid.New(), uuid.New()
				actor, principal := authz.User(actorID), authz.ServiceAccount(accountID)
				resource := authz.Environment(environmentID)
				relationships := &accessTestRelationships{grants: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: resource}}}
				status := accessTestStatus{disabled: make(map[uuid.UUID]bool)}
				checker := &accessTestAuthorizer{}
				locks := 0
				locker := accessTestLocker{before: func() {
					locks++
					if operation == "select" && locks == 1 {
						return // Revoke between the external validation and final mutation.
					}
					if disabled {
						status.disabled[actorID] = true
					} else {
						checker.deny = true
					}
				}}
				authorizer, err := authz.NewRequestAuthorizer(checker.ResourceRole, status.AllowsBrowserPrincipal, unavailableTestCredential, nil)
				if err != nil {
					t.Fatal(err)
				}
				target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/selected"}
				store := accessTestDirectoryWithAccount(accountID).withParent(environmentID, target.Parent)
				catalog := accessTestTargetCatalog{ids: []authz.ResourceTarget{target}}
				service, err := NewService(authorizer, relationships, store, locker, catalog, nil)
				if err != nil {
					t.Fatal(err)
				}
				switch operation {
				case "create":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOperator), ScopeEnvironment, nil)
				case "update":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeEnvironment, nil)
				case "select":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeSelectedItems, []authz.ResourceTarget{target})
				case "delete":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), nil, "", nil)
				}
				if !errors.Is(err, authz.ErrForbidden) {
					t.Fatalf("mutation after actor lost access = %v", err)
				}
				if relationships.grantWrites != 0 || len(relationships.grants) != 1 || relationships.grants[0].Relation != authz.RelationViewer {
					t.Fatal("revoked actor changed grants")
				}
			})
		}
	}
}

func TestGrantMutationsRejectInvalidRoleOrScope(t *testing.T) {
	env, actor, principal := uuid.New(), authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/selected"}
	viewer, admin := authz.RelationViewer, authz.RelationAdmin
	original := []authz.Relationship{
		{Principal: principal, Relation: viewer, Resource: authz.Item(env, target)},
		{Principal: principal, Relation: admin, Resource: authz.Environment(env)},
	}
	relationships := &accessTestRelationships{grants: slices.Clone(original)}
	store := accessTestDirectoryWithAccount(principal.ID).withParent(env, target.Parent)
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, accessTestTargetCatalog{ids: []authz.ResourceTarget{target}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown, empty := authz.Relation("unknown"), authz.Relation("")
	for _, tc := range []struct {
		name          string
		before, after *authz.Relation
		scope         Scope
		targets       []authz.ResourceTarget
		want          error
	}{
		{"absent roles", nil, nil, "", nil, ErrInvalid},
		{"create empty role", nil, &empty, ScopeEnvironment, nil, ErrInvalid},
		{"create unknown role", nil, &unknown, ScopeEnvironment, nil, ErrInvalid},
		{"create empty scope", nil, &viewer, "", nil, ErrInvalid},
		{"update empty role", &viewer, &empty, ScopeEnvironment, nil, ErrInvalid},
		{"update unknown role", &viewer, &unknown, ScopeEnvironment, nil, ErrInvalid},
		{"update empty scope", &viewer, &viewer, "", nil, ErrInvalid},
		{"update empty old role", &empty, &viewer, ScopeEnvironment, nil, ErrInvalid},
		{"update unknown old role", &unknown, &viewer, ScopeEnvironment, nil, ErrInvalid},
		{"delete unknown old role", &unknown, nil, "", nil, ErrInvalid},
		{"delete empty old role", &empty, nil, "", nil, ErrInvalid},
		{"delete with scope", &viewer, nil, ScopeEnvironment, nil, ErrInvalid},
		{"delete with targets", &viewer, nil, "", []authz.ResourceTarget{target}, ErrInvalid},
		{"environment with targets", &viewer, &viewer, ScopeEnvironment, []authz.ResourceTarget{target}, ErrInvalid},
		{"selection without targets", &viewer, &viewer, ScopeSelectedItems, nil, ErrInvalid},
		{"duplicate target", &viewer, &viewer, ScopeSelectedItems, []authz.ResourceTarget{target, target}, ErrInvalid},
		{"selected owner", &viewer, new(authz.RelationOwner), ScopeSelectedItems, []authz.ResourceTarget{target}, ErrInvalid},
		{"create existing role", nil, &admin, ScopeEnvironment, nil, ErrConflict},
		{"move to existing role", &viewer, &admin, ScopeEnvironment, nil, ErrConflict},
		{"delete absent role", new(authz.RelationOperator), nil, "", nil, ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := service.ChangeGrant(t.Context(), actor, env, principal, tc.before, tc.after, tc.scope, tc.targets)
			if !errors.Is(err, tc.want) || relationships.grantWrites != 0 || !slices.Equal(relationships.grants, original) {
				t.Fatalf("grant mutation = %v, want %v without modifying access", err, tc.want)
			}
		})
	}
}

func TestGrantChangesRequireCompletePrincipalScope(t *testing.T) {
	env, actor, principal := uuid.New(), authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	role := authz.RelationViewer
	whole := authz.Relationship{Principal: principal, Relation: role, Resource: authz.Environment(env)}
	target := authz.ResourceTarget{Parent: testParent(uuid.New()), ItemID: "selected"}
	scoped := authz.Relationship{Principal: principal, Relation: role, Resource: authz.Parent(env, target.Parent)}
	relationships := &accessTestRelationships{grants: []authz.Relationship{whole}}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(principal.ID), accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, rows := range [][]authz.Relationship{{whole, whole}, {scoped}} {
		relationships.grants = rows
		if _, err := service.List(t.Context(), actor, env); !errors.Is(err, authz.ErrAuthorizationStore) {
			t.Fatalf("listed duplicate or unrepresentable grants: %v", err)
		}
		if _, err := service.ChangeGrant(t.Context(), actor, env, principal, &role, nil, "", nil); !errors.Is(err, authz.ErrAuthorizationStore) || relationships.grantWrites != 0 {
			t.Fatalf("changed duplicate or unrepresentable grants: %v", err)
		}
	}
	scoped.Principal = authz.Group(uuid.New())
	relationships.grants = []authz.Relationship{whole, scoped}
	relationships.grantWriteErr = authz.ErrAuthorizationStore
	if _, err := service.ChangeGrant(t.Context(), actor, env, principal, &role, new(authz.RelationOperator), ScopeEnvironment, nil); !errors.Is(err, authz.ErrAuthorizationStore) || relationships.grantWrites != 1 {
		t.Fatalf("role replacement ignored its principal scope or write failure: %v", err)
	}
	relationships.grantWriteErr = nil
	relationships.grants[1].Principal = principal
	relationships.grants[1].Relation = authz.RelationOperator
	if _, err := service.ChangeGrant(t.Context(), actor, env, principal, &role, nil, "", nil); err != nil || relationships.grantWrites != 2 {
		t.Fatalf("unrelated role blocked revocation: %v", err)
	}
}

func TestGrantMutationsReadTargetIdentityOnce(t *testing.T) {
	for _, kind := range []authz.PrincipalKind{authz.PrincipalUser, authz.PrincipalServiceAccount} {
		for _, operation := range []string{"create", "update", "delete"} {
			for _, status := range []string{"active", "disabled"} {
				t.Run(string(kind)+"/"+operation+"/"+status, func(t *testing.T) {
					environmentID, targetID := uuid.New(), uuid.New()
					principal := authz.Principal{Kind: kind, ID: targetID}
					directory := &accessTestDirectory{entries: []db.GrantIdentityRecord{
						{ID: targetID, Kind: string(kind), Active: status == "active"},
					}}
					relationships := &accessTestRelationships{}
					if operation == "update" || operation == "delete" {
						relationships.grants = []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}}
					}
					service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					actor := authz.User(uuid.New())
					switch operation {
					case "create":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOperator), ScopeEnvironment, nil)
					case "update":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeEnvironment, nil)
					case "delete":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), nil, "", nil)
					}
					var want error
					if status != "active" && operation != "delete" {
						want = ErrDisabled
					}
					if !errors.Is(err, want) {
						t.Fatalf("grant mutation = %v, want %v", err, want)
					}
					if reads := directory.identityReads; reads != 1 {
						t.Fatalf("target directory reads = %d, want 1", reads)
					}
				})
			}
		}
	}
}

func TestGrantableIdentitySearchRejectsInvalidFilters(t *testing.T) {
	directory := &accessTestDirectory{}
	service, err := NewService(accessTestAuthorizer{}, &accessTestRelationships{}, directory, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, search := range []string{"Person\x00Name", "Person\xffName"} {
		if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), search, "", 50, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("search %q = %v, want invalid identity query", search, err)
		}
	}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), "", "unknown", 50, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown principal kind = %v, want invalid identity query", err)
	}
	if directory.reads != 0 {
		t.Fatal("invalid search reached the directory")
	}
}
