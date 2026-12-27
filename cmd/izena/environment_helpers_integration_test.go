//go:build integration

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
)

type environmentHTTPFixture struct {
	*identityHTTPFixture
	environmentService *environment.EnvironmentService
	assertAuditEvent   func(*httptest.ResponseRecorder, audit.Action)
}

func newEnvironmentHTTPFixture(t *testing.T, pool *db.Pool) *environmentHTTPFixture {
	t.Helper()
	identityFixture := newIdentityHTTPFixture(t, pool)
	ctx, auditDB := identityFixture.ctx, identityFixture.auditDB
	authorization := identityFixture.authorization
	requestAuthorizer, sessions := identityFixture.dependencies.Authorizer, identityFixture.dependencies.Sessions
	mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, mutationLocker)
	if err != nil {
		t.Fatalf("environment.NewEnvironmentService() error = %v", err)
	}
	fixture := &environmentHTTPFixture{
		identityHTTPFixture: identityFixture,
		environmentService:  environmentService,
	}
	fixture.dependencies.Environments = environmentService
	fixture.assertAuditEvent = func(response *httptest.ResponseRecorder, action audit.Action) {
		t.Helper()
		requestID := response.Header().Get(httpserver.RequestIDHeader)
		if requestID == "" {
			t.Fatal("mutation response did not include a request ID")
		}
		var count int
		if err := auditDB.QueryRowContext(ctx, "select count(*) from audit_events where request_id = $1 and action = $2", requestID, action).Scan(&count); err != nil {
			t.Fatalf("count %s audit events for request %s: %v", action, requestID, err)
		}
		if count != 1 {
			t.Fatalf("request %s has %d %s audit events, want exactly one", requestID, count, action)
		}
		var status string
		var completedAt time.Time
		if err := auditDB.QueryRowContext(ctx, "select status, completed_at from audit_events where request_id = $1 and action = $2", requestID, action).Scan(&status, &completedAt); err != nil {
			t.Fatalf("read %s audit event for request %s: %v", action, requestID, err)
		}
		if status != string(audit.StatusSucceeded) || completedAt.IsZero() {
			t.Fatalf("request %s audit event = status %q completed_at %v, want succeeded with completion", requestID, status, completedAt)
		}
	}
	return fixture
}

func (f *environmentHTTPFixture) assertGrantPrincipal(t *testing.T, res *httptest.ResponseRecorder, action audit.Action, role, previous string) {
	t.Helper()
	f.assertAuditEvent(res, action)
	var name, gotRole, gotPrevious string
	err := f.auditDB.QueryRowContext(f.ctx, `SELECT details->>'user_name', details->>'role', COALESCE(details->>'previous_role', '')
		FROM audit_events WHERE request_id = $1 AND action = $2`, res.Header().Get(httpserver.RequestIDHeader), action).Scan(&name, &gotRole, &gotPrevious)
	if err != nil || name != f.member.DisplayName || gotRole != role || gotPrevious != previous {
		t.Fatalf("incorrect %s audit for principal, role %q, prior role %q: %v", action, gotRole, gotPrevious, err)
	}
}

func (f *environmentHTTPFixture) assertMemberEnvironment(t *testing.T, id uuid.UUID) {
	t.Helper()
	get := func(path string) []byte {
		return apiResponse(t, f.doAs(authz.User(f.member.ID), http.MethodGet, path, ""), http.StatusOK)
	}
	const environments = "/api/v1/environments"
	get(environments + "/" + id.String())
	envs := decodeResponse[api.EnvironmentPage](t, get(environments+"?limit=1"))
	if envs.Total != 1 || len(envs.Items) != 1 || envs.Items[0].Id != id {
		t.Fatal("grant did not restrict discovery to the parent environment")
	}
}

func (f *environmentHTTPFixture) setupAccess(t *testing.T, catalog access.TargetCatalog, tracker access.ItemTracker, activity *census.Service) {
	t.Helper()
	locker := browserMutationLocker{locker: f.pool, sessions: f.dependencies.Sessions}
	grants, err := access.NewService(f.dependencies.Authorizer, f.authorization, f.pool, locker, catalog, tracker)
	if err != nil {
		t.Fatal(err)
	}
	f.dependencies.Access = grants
	f.dependencies.Census = activity
}

func (f *environmentHTTPFixture) serve() {
	f.httpServer = newHTTPServer(&config.Config{PublicURL: identityHTTPOrigin, HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, f.ctx, f.dependencies)
}

func newActivityFixture(t *testing.T) *environmentHTTPFixture {
	t.Helper()
	f := newEnvironmentHTTPFixture(t, dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4))
	service, err := census.NewService(f.pool, censusAccess{f.dependencies.Authorizer, f.dependencies.Sessions}, f.authorization.ListEnvironmentPaths, census.ActivityReader(f.pool))
	if err != nil {
		t.Fatal(err)
	}
	f.setupAccess(t, nil, nil, service)
	f.serve()
	return f
}

// Only token authentication is stubbed. Authorization reloads the grant from the database.
func (f *environmentHTTPFixture) scopedAdmin(t *testing.T, grant db.CredentialGrant) authz.Principal {
	t.Helper()
	actor := f.adminPrincipal
	actor.CredentialID = uuid.New()
	if err := f.pool.CreateAPIToken(f.ctx, db.APITokenRecord{
		Status: db.APITokenActive, ID: actor.CredentialID, UserID: actor.ID, Name: "scoped", CreatedAt: time.Now(),
		Grants: []db.CredentialGrant{grant},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pool.DeleteAPIToken(f.ctx, actor.CredentialID) })
	f.dependencies.Bearer = &testBearer{principal: actor}
	f.serve()
	return actor
}
