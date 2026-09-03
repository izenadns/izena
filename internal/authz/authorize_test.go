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

func (o *recordingObserver) ObserveAuthz(operation, decision string, duration time.Duration) {
	o.operation, o.decision, o.duration = operation, decision, duration
	o.calls++
}

type recordingChecker struct {
	allowed bool
	err     error
	got     struct {
		principal Principal
		relation  Relation
		resource  Resource
	}
}

type requestPrincipalActivity struct {
	enabled bool
	err     error
}

func (s requestPrincipalActivity) PrincipalEnabled(context.Context, Principal) (bool, error) {
	return s.enabled, s.err
}

func TestRequestAuthorizerRejectsInactivePrincipalsOnEveryResource(t *testing.T) {
	for _, principal := range []Principal{User("disabled-user"), ServiceAccount("disabled-account")} {
		t.Run(string(principal.Kind), func(t *testing.T) {
			authorizer, err := NewRequestAuthorizer(&recordingChecker{allowed: true}, requestPrincipalActivity{}, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			checks := map[string]func() error{
				"system": func() error {
					return authorizer.RequireGlobalAdministrator(t.Context(), principal)
				},
				"environment": func() error {
					return authorizer.Authorize(t.Context(), principal, PermissionManageEnvironment, Environment("environment"))
				},
				"server": func() error {
					return authorizer.Authorize(t.Context(), principal, PermissionManageServer, Server("server"))
				},
				"zone": func() error {
					return authorizer.AuthorizeZone(t.Context(), principal, PermissionManageZone, "environment", ZoneTarget{ServerID: "server", ZoneID: "example.test."})
				},
			}
			for resource, check := range checks {
				t.Run(resource, func(t *testing.T) {
					if err := check(); !errors.Is(err, ErrForbidden) {
						t.Fatalf("disabled principal authorization = %v, want forbidden", err)
					}
				})
			}
		})
	}
}

func TestRequestAuthorizerFailsClosedWhenPrincipalDirectoryIsUnavailable(t *testing.T) {
	canary := "private directory failure"
	authorizer, err := NewRequestAuthorizer(&recordingChecker{allowed: true}, requestPrincipalActivity{err: errors.New(canary)}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []func() error{
		func() error {
			return authorizer.RequireGlobalAdministrator(t.Context(), User("user"))
		},
		func() error {
			return authorizer.AuthorizeZone(t.Context(), ServiceAccount("account"), PermissionManageZone, "environment", ZoneTarget{ServerID: "server", ZoneID: "example.test."})
		},
	} {
		if err := check(); !errors.Is(err, ErrAuthorizationUnavailable) || strings.Contains(err.Error(), canary) {
			t.Fatalf("unavailable principal directory = %v, want safe unavailable error", err)
		}
	}
}

func (c *recordingChecker) Check(_ context.Context, principal Principal, relation Relation, resource Resource) (bool, error) {
	c.got.principal = principal
	c.got.relation = relation
	c.got.resource = resource
	return c.allowed, c.err
}

func (c *recordingChecker) CheckZone(context.Context, Principal, Relation, string, ZoneTarget) (bool, error) {
	return c.allowed, c.err
}

func (c *recordingChecker) EffectiveZoneRole(context.Context, Principal, string, ZoneTarget) (Relation, error) {
	if c.allowed {
		return RelationOperator, c.err
	}
	return "", c.err
}

func TestAuthorizeZoneReadRequiresAnEffectiveRole(t *testing.T) {
	checker := &recordingChecker{}
	authorizer, err := NewRequestAuthorizer(checker, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	principal := User("operator")
	target := ZoneTarget{ServerID: "server", ZoneID: "zone.test."}
	if role, err := authorizer.AuthorizeZoneRead(t.Context(), principal, "environment", target); role != "" || !errors.Is(err, ErrForbidden) {
		t.Fatalf("ungranted zone read = %q, %v; want forbidden", role, err)
	}
	checker.allowed = true
	if role, err := authorizer.AuthorizeZoneRead(t.Context(), principal, "environment", target); role != RelationOperator || err != nil {
		t.Fatalf("granted zone read = %q, %v; want operator", role, err)
	}
}

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, ErrAuthorizationStore
}

func TestRequestAuthorizerMapsPermissionsAndDenials(t *testing.T) {
	checker := &recordingChecker{allowed: true}
	authorizer, err := NewRequestAuthorizer(checker, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	principal := User("user-1")
	server := Server("server-1")
	if err := authorizer.Authorize(context.Background(), principal, PermissionOperateServer, server); err != nil {
		t.Fatalf("Authorize() error = %v", err)
	}
	if checker.got.relation != RelationOperator || checker.got.resource != server || checker.got.principal != principal {
		t.Fatalf("checker received %+v, want server operator for %+v", checker.got, principal)
	}
	if err := authorizer.RequireGlobalAdministrator(context.Background(), principal); err != nil {
		t.Fatalf("RequireGlobalAdministrator() error = %v", err)
	}

	checker.allowed = false
	if err := authorizer.Authorize(context.Background(), principal, PermissionOperateServer, server); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Authorize() error = %v, want ErrForbidden", err)
	}
	if err := authorizer.AuthorizeHidden(context.Background(), principal, PermissionOperateServer, server); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AuthorizeHidden() error = %v, want ErrNotFound", err)
	}
}

func TestRequestAuthorizerMapsEveryPermission(t *testing.T) {
	checker := &recordingChecker{allowed: true}
	authorizer, err := NewRequestAuthorizer(checker, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	tests := []struct {
		name       string
		permission Permission
		resource   Resource
		want       Relation
	}{
		{name: "view environment", permission: PermissionViewEnvironment, resource: Environment("environment-1"), want: RelationViewer},
		{name: "manage environment", permission: PermissionManageEnvironment, resource: Environment("environment-1"), want: RelationAdmin},
		{name: "operate server", permission: PermissionOperateServer, resource: Server("server-1"), want: RelationOperator},
		{name: "manage server", permission: PermissionManageServer, resource: Server("server-1"), want: RelationAdmin},
		{name: "manage system", permission: PermissionManageSystem, resource: System("global"), want: RelationAdmin},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := authorizer.Authorize(context.Background(), User("user-1"), test.permission, test.resource); err != nil {
				t.Fatalf("Authorize() error = %v", err)
			}
			if checker.got.relation != test.want || checker.got.resource != test.resource {
				t.Fatalf("checker received relation=%s resource=%+v, want relation=%s resource=%+v", checker.got.relation, checker.got.resource, test.want, test.resource)
			}
		})
	}
}

func TestRequestAuthorizerFailsClosedOnStoreError(t *testing.T) {
	checker := &recordingChecker{err: ErrAuthorizationStore}
	authorizer, err := NewRequestAuthorizer(checker, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	err = authorizer.Authorize(context.Background(), User("user-1"), PermissionViewEnvironment, Environment("environment-1"))
	if !errors.Is(err, ErrAuthorizationUnavailable) || !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("Authorize() error = %v, want unavailable + store error", err)
	}
}

func TestRequestAuthorizerRedactsDependencyDetails(t *testing.T) {
	canary := "database-password-canary"
	authorizer, err := NewRequestAuthorizer(&recordingChecker{err: errors.New(canary)}, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	err = authorizer.Authorize(context.Background(), User("user-1"), PermissionViewEnvironment, Environment("environment-1"))
	if !errors.Is(err, ErrAuthorizationUnavailable) {
		t.Fatalf("Authorize() error = %v, want ErrAuthorizationUnavailable", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("Authorize() exposed dependency details: %v", err)
	}
}

func TestRequestAuthorizerFailsClosedOnCanceledContext(t *testing.T) {
	authorizer, err := NewRequestAuthorizer(&recordingChecker{allowed: true}, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = authorizer.Authorize(ctx, User("user-1"), PermissionViewEnvironment, Environment("environment-1"))
	if !errors.Is(err, ErrAuthorizationUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Authorize() error = %v, want unavailable + context.Canceled", err)
	}
}

func TestRequestAuthorizerRejectsPermissionResourceMismatches(t *testing.T) {
	authorizer, err := NewRequestAuthorizer(&recordingChecker{allowed: true}, activeTestPrincipals{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	tests := []struct {
		name       string
		permission Permission
		resource   Resource
		want       error
	}{
		{"unknown permission", Permission("system.superuser"), Environment("environment-1"), ErrInvalidPermission},
		{"environment permission on server", PermissionViewEnvironment, Server("server-1"), ErrInvalidResource},
		{"server helper with environment", PermissionOperateServer, Environment("environment-1"), ErrInvalidResource},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := authorizer.Authorize(context.Background(), User("user-1"), test.permission, test.resource)
			if !errors.Is(err, test.want) {
				t.Fatalf("Authorize() error = %v, want %v", err, test.want)
			}
		})
	}
	if err := authorizer.Authorize(context.Background(), Principal{}, PermissionViewEnvironment, Environment("environment-1")); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("Authorize() invalid principal error = %v, want ErrInvalidPrincipal", err)
	}
}

func TestRequestAuthorizerObservesAllowDenyAndError(t *testing.T) {
	for _, test := range []struct {
		permission Permission
		authorize  func(*RequestAuthorizer) error
	}{
		{PermissionViewEnvironment, func(a *RequestAuthorizer) error {
			return a.Authorize(t.Context(), User("user-1"), PermissionViewEnvironment, Environment("environment-1"))
		}},
		{PermissionViewZone, func(a *RequestAuthorizer) error {
			return a.AuthorizeZone(t.Context(), User("user-1"), PermissionViewZone, "environment-1", ZoneTarget{ServerID: "server-1", ZoneID: "example.test."})
		}},
	} {
		t.Run(string(test.permission), func(t *testing.T) {
			observer := &recordingObserver{}
			checker := &recordingChecker{allowed: true}
			authorizer, err := NewRequestAuthorizer(checker, activeTestPrincipals{}, unavailableTestCredential, observer)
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
				{false, ErrAuthorizationStore, ErrAuthorizationUnavailable, "error"},
			} {
				checker.allowed, checker.err = outcome.allowed, outcome.err
				if err := test.authorize(authorizer); !errors.Is(err, outcome.wantErr) {
					t.Fatalf("%s authorization = %v, want %v", outcome.decision, err, outcome.wantErr)
				}
				if observer.operation != string(test.permission) || observer.decision != outcome.decision || observer.duration < 0 || observer.calls != index+1 {
					t.Fatalf("%s observation = %+v; want one observation per decision", outcome.decision, observer)
				}
			}
		})
	}
}
