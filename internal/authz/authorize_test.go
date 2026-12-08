package authz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

type recordingObserver struct {
	operation string
	decision  string
	duration  time.Duration
	calls     int
}

func (o *recordingObserver) ObserveAuthz(_ context.Context, operation, decision string, duration time.Duration) {
	o.operation, o.decision, o.duration = operation, decision, duration
	o.calls++
}

type requestTestChecker struct {
	allowed bool
	err     error
}

type deniedBrowserAdmission struct{}

func (deniedBrowserAdmission) AllowsBrowserPrincipal(context.Context, Principal) bool {
	return false
}

func TestRequestAuthorizerRejectsActorsWithoutBrowserAdmission(t *testing.T) {
	environmentID := uuid.New()
	for _, principal := range []Principal{User(testID("disabled-user")), ServiceAccount(testID("disabled-account"))} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			authorizer, err := NewRequestAuthorizer((&requestTestChecker{allowed: true}).ResourceRole, deniedBrowserAdmission{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			checks := map[string]func() error{
				"system": func() error {
					return authorizer.RequireGlobalAdministrator(t.Context(), principal)
				},
				"environment": func() error {
					return authorizer.Authorize(t.Context(), principal, RelationAdmin, Environment(environmentID))
				},
				"server": func() error {
					return authorizer.Authorize(t.Context(), principal, RelationAdmin, Server(uuid.New(), testID("server")))
				},
				"zone": func() error {
					return authorizer.Authorize(t.Context(), principal, RelationAdmin, Zone(environmentID, ZoneTarget{ServerID: testID("server"), ZoneID: "example.test."}))
				},
			}
			for resource, check := range checks {
				t.Run(resource, func(t *testing.T) {
					if err := check(); !errors.Is(err, ErrForbidden) {
						t.Fatalf("unadmitted principal authorization = %v, want forbidden", err)
					}
				})
			}
		})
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

func TestAuthorizeZoneReadRequiresAnEffectiveRole(t *testing.T) {
	environmentID := uuid.New()
	checker := &requestTestChecker{}
	authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	principal := User(testID("operator"))
	target := ZoneTarget{ServerID: testID("server"), ZoneID: "zone.test."}
	if role, err := authorizer.AuthorizeZoneRead(t.Context(), principal, environmentID, target); role != "" || !errors.Is(err, ErrForbidden) {
		t.Fatalf("ungranted zone read = %q, %v; want forbidden", role, err)
	}
	checker.allowed = true
	if role, err := authorizer.AuthorizeZoneRead(t.Context(), principal, environmentID, target); role != RelationOperator || err != nil {
		t.Fatalf("granted zone read = %q, %v; want operator", role, err)
	}
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, ErrAuthorizationStore
}

func TestRequestAuthorizerCanHideDenials(t *testing.T) {
	checker := &requestTestChecker{}
	authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	principal := User(testID("user-1"))
	server := Server(uuid.New(), testID("server-1"))
	if err := authorizer.Authorize(context.Background(), principal, RelationOperator, server); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Authorize() error = %v, want ErrForbidden", err)
	}
	if err := authorizer.AuthorizeHidden(context.Background(), principal, RelationOperator, server); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AuthorizeHidden() error = %v, want ErrNotFound", err)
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
	err = authorizer.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Environment(uuid.New()))
	if !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("Authorize() error = %v, want ErrAuthorizationStore", err)
	}
	if strings.Contains(err.Error(), missingModel) {
		t.Fatalf("Authorize() exposed dependency details: %v", err)
	}
}

func TestRequestAuthorizerFailsClosedOnCanceledContext(t *testing.T) {
	authorizer, err := NewRequestAuthorizer((&requestTestChecker{allowed: true}).ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = authorizer.Authorize(ctx, User(testID("user-1")), RelationViewer, Environment(uuid.New()))
	if !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Authorize() error = %v, want unavailable + context.Canceled", err)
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
		{"owner on server", RelationOwner, Server(environmentID, testID("server-1")), ErrInvalidRelation},
		{"view system", RelationViewer, System(), ErrInvalidRelation},
		{"unknown resource kind", RelationViewer, Resource{}, ErrInvalidResource},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := authorizer.Authorize(context.Background(), User(testID("user-1")), test.relation, test.resource)
			if !errors.Is(err, test.want) {
				t.Fatalf("Authorize() error = %v, want %v", err, test.want)
			}
		})
	}
	if err := authorizer.Authorize(context.Background(), Principal{}, RelationViewer, Environment(environmentID)); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("Authorize() invalid principal error = %v, want ErrInvalidPrincipal", err)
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
		{"zone.view", func(a *RequestAuthorizer) error {
			return a.Authorize(t.Context(), User(testID("user-1")), RelationViewer, Zone(environmentID, ZoneTarget{ServerID: testID("server-1"), ZoneID: "example.test."}))
		}},
	} {
		t.Run(test.operation, func(t *testing.T) {
			observer := &recordingObserver{}
			checker := &requestTestChecker{allowed: true}
			authorizer, err := NewRequestAuthorizer(checker.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, observer.ObserveAuthz)
			if err != nil {
				t.Fatalf("NewRequestAuthorizer() error = %v", err)
			}
			for index, outcome := range []struct {
				allowed  bool
				err      error
				wantErr  error
				decision string
			}{
				{true, nil, nil, "allow"},
				{false, nil, ErrForbidden, "deny"},
				{false, ErrAuthorizationStore, ErrAuthorizationStore, "error"},
			} {
				checker.allowed, checker.err = outcome.allowed, outcome.err
				if err := test.authorize(authorizer); !errors.Is(err, outcome.wantErr) {
					t.Fatalf("%s authorization = %v, want %v", outcome.decision, err, outcome.wantErr)
				}
				if observer.operation != test.operation || observer.decision != outcome.decision || observer.duration < 0 || observer.calls != index+1 {
					t.Fatalf("%s observation = %+v; want one observation per decision", outcome.decision, observer)
				}
			}
		})
	}
}

func TestAuthorizeEnvironmentViewResolvesWholeOrScopedAccess(t *testing.T) {
	environmentID := uuid.New()
	serverID := testID("server-1")
	zoneResource := Zone(environmentID, ZoneTarget{ServerID: serverID, ZoneID: "example.test."})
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
	if err != nil || !whole.Unrestricted || pathCalls != 0 || observer.operation != "environment.view" || observer.decision != "allow" {
		t.Fatalf("whole-environment view = %+v, err=%v, pathCalls=%d, obs=%+v", whole, err, pathCalls, observer)
	}

	checker.allowed = false
	scoped, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		pathCalls++
		return map[Resource]Relation{zoneResource: RelationViewer}, nil
	})
	if err != nil || scoped.Unrestricted || scoped.Paths[zoneResource] != RelationViewer || pathCalls != 1 || observer.decision != "allow" {
		t.Fatalf("scoped view = %+v, err=%v, pathCalls=%d, obs=%+v", scoped, err, pathCalls, observer)
	}

	if _, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		return map[Resource]Relation{}, nil
	}); !errors.Is(err, ErrForbidden) || observer.decision != "deny" {
		t.Fatalf("empty scoped paths err = %v, obs = %+v; want forbidden", err, observer)
	}

	if _, err := authorizer.AuthorizeEnvironmentView(t.Context(), actor, environmentID, func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error) {
		return nil, ErrAuthorizationStore
	}); !errors.Is(err, ErrAuthorizationStore) || observer.decision != "error" {
		t.Fatalf("store error err = %v, obs = %+v; want authorization store error", err, observer)
	}
}
