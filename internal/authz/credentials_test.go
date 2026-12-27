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

func TestValidateCredentialGrantsChecksLiveRolesAndParentBindings(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	ownerID := uuid.New()
	owner := User(ownerID)
	environmentID, parentID := uuid.New(), uuid.New()
	first := ResourceTarget{Parent: testParent(parentID), ItemID: "item/one"}
	second := ResourceTarget{Parent: testParent(parentID), ItemID: "item/two"}
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, environmentID, nil, []ResourceTarget{first, second}); err != nil {
		t.Fatal(err)
	}
	parents := map[db.ParentRef]uuid.UUID{testParent(parentID): environmentID}
	grants := []db.CredentialGrant{
		testCredentialGrant(environmentID, parentID, first.ItemID, RelationViewer),
		testCredentialGrant(environmentID, parentID, second.ItemID, RelationOperator),
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); err != nil {
		t.Fatalf("matching grants = %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOperator, "", environmentID, []ResourceTarget{second}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked item allowed a new credential ceiling: %v", err)
	}
	for _, item := range []string{" ", strings.Repeat("x", 256), "item\nexample."} {
		invalid := testCredentialGrant(environmentID, parentID, item, RelationViewer)
		if _, err := CredentialGrantParents([]db.CredentialGrant{invalid}); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Fatalf("invalid item error = %v", err)
		}
	}
	credential := owner
	credential.CredentialID = uuid.New()
	if _, err := contextWithCredential(ctx, credential, []db.CredentialGrant{{Role: string(RelationViewer)}}, false); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("invalid stored environment identifier = %v, want authorization store error", err)
	}
	parents[testParent(parentID)] = uuid.New()
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants, parents); !errors.Is(err, ErrInvalidCredentialGrant) {
		t.Fatalf("rebound parent allowed the old scope: %v", err)
	}

	t.Run("supports the maximum scope count and item length", func(t *testing.T) {
		if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOperator, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		otherParent := uuid.New()
		parents[testParent(parentID)], parents[testParent(otherParent)] = environmentID, environmentID
		proposed := []db.CredentialGrant{
			testCredentialGrant(environmentID, parentID, "", RelationViewer),
			testCredentialGrant(environmentID, otherParent, "", RelationViewer),
		}
		for i := range 98 {
			item := fmt.Sprintf("%s%02d.", strings.Repeat("🌐", 252), i)
			proposed = append(proposed, testCredentialGrant(environmentID, parentID, item, RelationOperator))
		}
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed, parents); err != nil {
			t.Fatalf("valid scopes at the 100-grant limit were rejected: %v", err)
		}
		principal := owner
		principal.CredentialID = uuid.New()
		admitted := admitTestCredential(t, ctx, principal, proposed)
		target := ResourceTarget{Parent: testParent(parentID), ItemID: *proposed[len(proposed)-1].ItemID}
		if role, err := a.ResourceRole(admitted, principal, Item(environmentID, target)); err != nil || role != RelationOperator {
			t.Fatalf("item role at the 100-grant ceiling = %s, %v; want operator", role, err)
		}
		delete(parents, testParent(otherParent))
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed, parents); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Fatalf("unbound parent scope = %v, want invalid grant", err)
		}
	})
}

func testCredentialGrant(environmentID, parentID uuid.UUID, itemID string, role Relation) db.CredentialGrant {
	grant := db.CredentialGrant{EnvironmentID: environmentID, Role: string(role)}
	if parentID != uuid.Nil {
		grant.Parent = new(testParent(parentID))
	}
	if itemID != "" {
		grant.ItemID = &itemID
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

func TestUnscopedPersonalCredentialTracksResourceAccess(t *testing.T) {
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
	if err := a.ChangeEnvironmentGrant(admitted, credential, RelationOperator, "", environment.EnvironmentID, nil, nil); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatal("an admitted credential was used to revoke an owner's role", err)
	}
	assertOperator(true)
	if grants, err := a.ListEnvironmentPaths(admitted, credential, environment.EnvironmentID); err != nil || len(grants) != 0 {
		t.Fatalf("environment role projected as selected grants: %v, %v", grants, err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOperator, "", environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertOperator(false)
}

func TestParentCredentialMatchesSelectedTargets(t *testing.T) {
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	owner := User(testID("parent-scope-owner"))
	environment := Environment(uuid.New())
	parentA, parentB, unselected := uuid.New(), uuid.New(), uuid.New()
	if err := a.ChangeEnvironmentGrant(ctx, owner, "", RelationOwner, environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = uuid.New()
	grants := []db.CredentialGrant{
		testCredentialGrant(environment.EnvironmentID, parentA, "", RelationOperator),
		testCredentialGrant(environment.EnvironmentID, parentB, "", RelationViewer),
		testCredentialGrant(environment.EnvironmentID, parentB, "item/example", RelationViewer),
	}
	admitted := admitTestCredential(t, ctx, credential, grants)
	resources := []Resource{environment}
	want := make(map[Resource]Relation)
	for _, id := range []uuid.UUID{parentA, parentB, unselected} {
		parent := Parent(environment.EnvironmentID, testParent(id))
		item := Item(environment.EnvironmentID, ResourceTarget{Parent: testParent(id), ItemID: "item/example"})
		resources = append(resources, parent, item)
		switch id {
		case parentA:
			want[parent], want[item] = RelationOperator, RelationOperator
		case parentB:
			want[parent], want[item] = RelationViewer, RelationViewer
		}
		if role, err := a.ResourceRole(admitted, credential, item); err != nil || role != want[item] {
			t.Fatalf("scoped item role = %q, %v; want %q", role, err, want[item])
		}
	}
	if roles, err := a.ResourceRoles(admitted, credential, resources); err != nil || !maps.Equal(roles, want) {
		t.Fatalf("batched scope roles = %v, %v; want %v", roles, err, want)
	}
	if err := a.ChangeEnvironmentGrant(ctx, owner, RelationOwner, "", environment.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(admitted, credential, Parent(environment.EnvironmentID, testParent(parentB)), RelationViewer); err != nil || role != "" {
		t.Fatalf("parent scope survived owner's lost permissions: %q, %v", role, err)
	}
	item := Item(environment.EnvironmentID, ResourceTarget{Parent: testParent(parentA), ItemID: "item/example"})
	if role, err := a.ResourceRole(admitted, credential, item); err != nil || role != "" {
		t.Fatalf("item scope survived owner's lost permissions: %q, %v", role, err)
	}
}

func TestCredentialAdministratorBoundary(t *testing.T) {
	ctx := t.Context()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	owner, account := User(uuid.New()), ServiceAccount(uuid.New())
	personal, machine := uuid.New(), uuid.New()
	records := map[uuid.UUID]db.APITokenRecord{
		personal: {ID: personal, UserID: owner.ID, Grants: []db.CredentialGrant{}},
		machine:  {ID: machine, ServiceAccountID: account.ID},
	}
	authorize, err := NewRequestAuthorizer(adapter.ResourceRole, func(context.Context, Principal) bool { return false },
		func(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
			record, ok := records[id]
			if !ok {
				return db.APITokenRecord{}, db.ErrAPITokenNotFound
			}
			return record, nil
		}, nil)
	if err != nil {
		t.Fatal(err)
	}

	credential := owner
	credential.CredentialID = personal
	personalCtx, err := authorize.Admit(ctx, credential)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.GrantInitialAccess(ctx, uuid.New(), []Principal{owner, account}); err != nil {
		t.Fatal(err)
	}
	if role, err := adapter.ResourceRole(ctx, owner, System(), RelationAdmin); err != nil || role != RelationAdmin {
		t.Fatalf("credential owner's system role = %q, %v, want admin", role, err)
	}
	if role, err := adapter.ResourceRole(personalCtx, credential, System(), RelationAdmin); err != nil || role != "" {
		t.Fatalf("personal credential inherited system administration: %q, %v", role, err)
	}

	for _, read := range []bool{true, false} {
		for _, id := range []uuid.UUID{personal, machine} {
			request, principal, err := authorize.ResolveBearerCredential(ctx, id, read)
			if err != nil {
				t.Fatal(err)
			}
			if read {
				other := principal
				other.CredentialID = uuid.New()
				if _, err := adapter.ResourceRole(request, other, System(), RelationAdmin); !errors.Is(err, ErrAuthorizationStore) {
					t.Fatal("administrator check reused another credential's admission", err)
				}
			}
			err = authorize.RequireGlobalAdministrator(request, principal)
			if id == personal && !errors.Is(err, ErrForbidden) || id == machine && err != nil {
				t.Fatalf("personal=%t read=%t authorization: %v", id == personal, read, err)
			}
			if err := adapter.EnsureGlobalAdministrator(request, principal); !errors.Is(err, ErrInvalidPrincipal) {
				t.Fatal("request credentials must never be grant targets")
			}
		}
	}
	request, principal, err := authorize.ResolveBearerCredential(ctx, machine, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.ResourceRole(request, principal, System(), RelationAdmin); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatal("mutation credential used before admission", err)
	}
	admitted, err := authorize.Admit(request, principal)
	if err != nil {
		t.Fatal(err)
	}
	if err := authorize.RequireGlobalAdministrator(admitted, principal); err != nil {
		t.Fatal("active administrator credential rejected", err)
	}
	delete(records, machine)
	if err := authorize.RequireGlobalAdministrator(admitted, principal); !errors.Is(err, ErrForbidden) {
		t.Fatal("mutation reused a revoked credential", err)
	}
	records[machine] = db.APITokenRecord{ID: machine, UserID: owner.ID}
	if err := authorize.RequireGlobalAdministrator(request, principal); !errors.Is(err, ErrForbidden) {
		t.Fatal("owner changed while waiting for the lock", err)
	}
}

func TestResolveBearerCredentialRequiresOneMatchingOwner(t *testing.T) {
	id, user, machine := uuid.New(), uuid.New(), uuid.New()
	for _, record := range []db.APITokenRecord{
		{ID: id},
		{ID: id, UserID: user, ServiceAccountID: machine},
		{ID: uuid.New(), UserID: user},
	} {
		a := RequestAuthorizer{loadCredential: func(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
			return record, nil
		}}
		if _, _, err := a.ResolveBearerCredential(t.Context(), id, true); !errors.Is(err, ErrForbidden) {
			t.Fatal("admitted an inconsistent credential", err)
		}
	}
}
