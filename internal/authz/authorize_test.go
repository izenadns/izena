package authz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

type requestTestChecker struct {
	allowed bool
	err     error
}

func TestRequestAuthorizerRejectsActorsWithoutBrowserAdmission(t *testing.T) {
	authorizer, err := NewRequestAuthorizer(
		(&requestTestChecker{allowed: true}).ResourceRole,
		func(context.Context, Principal) bool { return false },
		unavailableTestCredential, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, principal := range []Principal{User(uuid.New()), ServiceAccount(uuid.New())} {
		if err := authorizer.RequireGlobalAdministrator(t.Context(), principal); !errors.Is(err, ErrForbidden) {
			t.Fatalf("unadmitted %s authorization = %v, want forbidden", principal.Kind, err)
		}

		environmentID, parentID := uuid.New(), uuid.New()
		for _, resource := range []Resource{
			Environment(environmentID),
			Parent(environmentID, testParent(parentID)),
			Item(environmentID, ResourceTarget{Parent: testParent(parentID), ItemID: "item/example"}),
		} {
			if err := authorizer.Authorize(t.Context(), principal, RelationAdmin, resource); !errors.Is(err, ErrForbidden) {
				t.Fatalf("unadmitted %s authorization on %+v = %v, want forbidden", principal.Kind, resource, err)
			}
		}
	}
}

func (c *requestTestChecker) ResourceRole(_ context.Context, _ Principal, _ Resource, roles ...Relation) (Relation, error) {
	if c.allowed {
		if len(roles) != 0 {
			return roles[0], c.err
		}
		return RelationOperator, c.err
	}
	return "", c.err
}

func TestAuthorizeItemReadRequiresAnEffectiveRole(t *testing.T) {
	environmentID := uuid.New()
	checker := &requestTestChecker{}
	authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	principal := User(testID("operator"))
	target := ResourceTarget{Parent: testParent(testID("parent")), ItemID: "item/example"}
	if role, err := authorizer.AuthorizeItemRead(t.Context(), principal, environmentID, target); role != "" || !errors.Is(err, ErrForbidden) {
		t.Fatalf("ungranted item read = %q, %v; want forbidden", role, err)
	}
	checker.allowed = true
	if role, err := authorizer.AuthorizeItemRead(t.Context(), principal, environmentID, target); role != RelationOperator || err != nil {
		t.Fatalf("granted item read = %q, %v; want operator", role, err)
	}
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, ErrAuthorizationStore
}

func TestRequestAuthorizerCanHideDenials(t *testing.T) {
	checker := &requestTestChecker{}
	authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, actor := t.Context(), User(uuid.New())
	if err := authorizer.Authorize(ctx, actor, RelationAdmin, System()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ordinary denial: %v", err)
	}
	if err := authorizer.AuthorizeHidden(ctx, actor, RelationAdmin, System()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden denial: %v", err)
	}
	checker.err = ErrAuthorizationStore
	if err := authorizer.AuthorizeHidden(ctx, actor, RelationAdmin, System()); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("hidden lookup masked store failure: %v", err)
	}
	checker.err = ErrInvalidResource
	if err := authorizer.AuthorizeHidden(ctx, actor, RelationAdmin, System()); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("hidden lookup masked invalid resource: %v", err)
	}
}

func TestRequestAuthorizerFailsClosedOnStoreError(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	const missingModel = "01J00000000000000000000000"
	adapter.modelID = missingModel
	authorizer, err := NewRequestAuthorizer(adapter.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	if err := authorizer.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Environment(uuid.Nil)); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("invalid environment was classified as a store failure: %v", err)
	}
	err = authorizer.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Environment(uuid.New()))
	if !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("Authorize() error = %v, want ErrAuthorizationStore", err)
	}
	if strings.Contains(err.Error(), missingModel) {
		t.Fatalf("Authorize() exposed dependency details: %v", err)
	}
}

func TestRequestAuthorizerFailsClosedOnCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lookup := func(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
		cancel()
		return db.APITokenRecord{}, db.ErrQuery
	}
	authorizer, err := NewRequestAuthorizer(
		(&requestTestChecker{allowed: true}).ResourceRole,
		activeTestPrincipals{}.AllowsBrowserPrincipal, lookup, nil,
	)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	if _, _, err := authorizer.ResolveBearerCredential(ctx, uuid.New(), true); !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("credential lookup error = %v, want store + context cancellation", err)
	}
	if err := authorizer.RequireGlobalAdministrator(ctx, User(uuid.New())); !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled authorization = %v, want unavailable + context cancellation", err)
	}

	checkCtx, stop := context.WithCancel(t.Context())
	defer stop()
	authorizer.checker = func(context.Context, Principal, Resource, ...Relation) (Relation, error) {
		stop()
		return RelationAdmin, nil
	}
	if err := authorizer.RequireGlobalAdministrator(checkCtx, User(uuid.New())); !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("authorization canceled during the check = %v, want unavailable + context cancellation", err)
	}
}

func TestRequestAuthorizerRejectsUnsupportedRelations(t *testing.T) {
	environmentID := uuid.New()
	authorizer, err := NewRequestAuthorizer((&requestTestChecker{allowed: true}).ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	tests := []struct {
		name     string
		relation Relation
		resource Resource
		want     error
	}{
		{"unknown relation", Relation("superuser"), Environment(environmentID), ErrInvalidRelation},
		{"operator on environment", RelationOperator, Environment(environmentID), ErrInvalidRelation},
		{"owner on parent", RelationOwner, Parent(environmentID, testParent(testID("parent-1"))), ErrInvalidRelation},
		{"view system", RelationViewer, System(), ErrInvalidRelation},
		{"unknown resource kind", RelationAdmin, Resource{}, ErrInvalidResource},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := authorizer.Authorize(t.Context(), User(uuid.New()), test.relation, test.resource)
			if !errors.Is(err, test.want) {
				t.Fatalf("Authorize() error = %v, want %v", err, test.want)
			}
		})
	}
	if err := authorizer.Authorize(t.Context(), Principal{}, RelationAdmin, System()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Authorize() invalid principal error = %v, want ErrForbidden", err)
	}
}

func TestRequestAuthorizerObservesAllowDenyAndError(t *testing.T) {
	environmentID := uuid.New()
	for _, test := range []struct {
		operation string
		authorize func(*RequestAuthorizer) error
	}{
		{"environment.view", func(a *RequestAuthorizer) error {
			return a.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Environment(environmentID))
		}},
		{"item.view", func(a *RequestAuthorizer) error {
			return a.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Item(environmentID, ResourceTarget{Parent: testParent(testID("parent-1")), ItemID: "item/example"}))
		}},
	} {
		t.Run(test.operation, func(t *testing.T) {
			observer := &recordingObserver{}
			checker := &requestTestChecker{allowed: true}
			authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, observer.ObserveAuthz)
			if err != nil {
				t.Fatalf("NewRequestAuthorizer() error = %v", err)
			}
			for _, outcome := range []struct {
				allowed  bool
				err      error
				wantErr  error
				decision string
			}{
				{true, nil, nil, "allow"},
				{false, nil, ErrForbidden, "deny"},
				{false, errors.New("private checker detail"), ErrAuthorizationStore, "error"},
			} {
				checker.allowed, checker.err = outcome.allowed, outcome.err
				if err := test.authorize(authorizer); !errors.Is(err, outcome.wantErr) {
					t.Fatalf("%s authorization = %v, want %v", outcome.decision, err, outcome.wantErr)
				}
				observer.checkAndReset(t, test.operation, outcome.decision)
			}
		})
	}
}

func TestAuthorizeEnvironmentViewResolvesWholeOrScopedAccess(t *testing.T) {
	environmentID := uuid.New()
	parentID := testID("parent-1")
	itemResource := Item(environmentID, ResourceTarget{Parent: testParent(parentID), ItemID: "item/example"})
	actor := User(testID("scoped-user"))

	observer := &recordingObserver{}
	checker := &requestTestChecker{allowed: true}
	authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, observer.ObserveAuthz)
	if err != nil {
		t.Fatal(err)
	}

	pathCalls := 0
	whole, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		pathCalls++
		return nil, nil
	})
	if err != nil || !whole.Unrestricted || pathCalls != 0 {
		t.Fatalf("whole-environment view = %+v, err=%v, pathCalls=%d", whole, err, pathCalls)
	}
	observer.checkAndReset(t, "environment.view", "allow")

	checker.allowed = false
	scoped, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		pathCalls++
		return map[Resource]Relation{itemResource: RelationViewer}, nil
	})
	if err != nil || scoped.Unrestricted || scoped.Paths[itemResource] != RelationViewer || pathCalls != 1 {
		t.Fatalf("scoped view = %+v, err=%v, pathCalls=%d", scoped, err, pathCalls)
	}
	observer.checkAndReset(t, "environment.view", "allow")

	if _, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		return map[Resource]Relation{}, nil
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty scoped paths err = %v, want forbidden", err)
	}
	observer.checkAndReset(t, "environment.view", "deny")

	if _, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		return nil, ErrAuthorizationStore
	}); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("store error err = %v, want authorization store error", err)
	}
	observer.checkAndReset(t, "environment.view", "error")
}

func TestEnvironmentReadScopeResolvesOnlyLiveParents(t *testing.T) {
	ctx, env := t.Context(), uuid.New()
	selected, whole := testParent(uuid.New()), testParent(uuid.New())
	other := db.ParentRef{Kind: "other", ID: selected.ID}
	detached := testParent(uuid.New())
	item := ResourceTarget{Parent: selected, ItemID: "allowed"}
	scope := EnvironmentReadScope{Paths: map[Resource]Relation{
		Item(env, item):    RelationViewer,
		Parent(env, whole): RelationViewer,
		Item(env, ResourceTarget{Parent: whole, ItemID: "also-allowed"}): RelationViewer,
		Parent(env, other):           RelationViewer,
		Parent(env, detached):        RelationViewer,
		Parent(uuid.New(), selected): RelationViewer,
	}}
	live := map[db.ParentRef]uuid.UUID{selected: env, whole: env, other: uuid.New()}
	lookup := func(_ context.Context, refs []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
		if len(refs) != 4 || !slices.IsSortedFunc(refs, db.CompareParents) {
			t.Fatalf("expected one ordered lookup per parent, got %v", refs)
		}
		return live, nil
	}
	targets, err := scope.Resolve(ctx, env, lookup)
	if err != nil || len(targets) != 2 || !targets.WholeParent(whole) || !targets.Allows(whole, "any") ||
		!targets.Allows(selected, item.ItemID) || targets.Allows(selected, "hidden") || targets.Allows(other, item.ItemID) || targets.WholeParent(detached) {
		t.Fatalf("resolved scope = %v, %v", targets, err)
	}
	clear(live)
	if _, err := scope.Resolve(ctx, env, lookup); !errors.Is(err, ErrForbidden) {
		t.Fatalf("detached scope = %v", err)
	}
	unrestricted, err := (EnvironmentReadScope{Unrestricted: true}).Resolve(ctx, env, nil)
	if err != nil || unrestricted != nil || !unrestricted.Allows(other, item.ItemID) {
		t.Fatalf("unrestricted scope = %v, %v", unrestricted, err)
	}
}
