//go:build integration

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/api"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

// Interrupt a request immediately after a real authorization check.
type fixtureDNSAccess struct {
	browserMutationLocker
	after func(context.Context) error
}

func (a *fixtureDNSAccess) WithDNSAccess(ctx context.Context, actor authz.Principal, check func(context.Context) error) error {
	if err := a.browserMutationLocker.WithDNSAccess(ctx, actor, check); err != nil {
		return err
	}
	if a.after != nil {
		return a.after(ctx)
	}
	return nil
}

type environmentHTTPFixture struct {
	dnsAccess   *fixtureDNSAccess
	zoneOptions dns.Options
	workKey     secrets.MasterKey
	reports     *census.Reports
	*identityHTTPFixture
	serverService      *server.Service
	environmentService *environment.EnvironmentService
	assertAuditEvent   func(*httptest.ResponseRecorder, audit.Action)
}

func newEnvironmentHTTPFixture(t *testing.T, providers ...connector.Provider) *environmentHTTPFixture {
	t.Helper()
	identityFixture := newIdentityHTTPFixture(t)
	ctx, pool, auditDB := identityFixture.ctx, identityFixture.pool, identityFixture.auditDB
	authorization := identityFixture.authorization
	requestAuthorizer, sessions := identityFixture.dependencies.Authorizer, identityFixture.dependencies.Sessions
	mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
	masterKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("secrets.NewMasterKey() error = %v", err)
	}
	registry, err := server.NewRegistry(providers...)
	if err != nil {
		t.Fatal(err)
	}
	// All fixture replicas need the same work key without bootstrapping
	// the shared database used by the installation tests.
	workKey, err := secrets.NewMasterKey(bytes.Repeat([]byte{1}, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	reports := census.NewReports(pool, workKey)
	dnsAccess := &fixtureDNSAccess{browserMutationLocker: mutationLocker}
	serverService, err := server.NewService(pool, requestAuthorizer, authorization, dnsAccess, masterKey, workKey, registry, reports)
	if err != nil {
		t.Fatalf("server.NewService() error = %v", err)
	}
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, mutationLocker)
	if err != nil {
		t.Fatalf("environment.NewEnvironmentService() error = %v", err)
	}
	zoneOptions := dns.Options{EditKey: masterKey, WorkKey: workKey,
		Dispatches:       pool,
		Audit:            identityFixture.dependencies.Audits.Writer(),
		ZoneGrantCleaner: authorization,
	}
	censusService, err := census.NewService(reports, pool, censusAccess{requestAuthorizer, sessions}, authorization.ListEnvironmentPaths, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	accessService, err := access.NewService(requestAuthorizer, authorization, pool, mutationLocker, serverService, reports)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &environmentHTTPFixture{
		identityHTTPFixture: identityFixture,
		dnsAccess:           dnsAccess, zoneOptions: zoneOptions, workKey: workKey, reports: reports,
		serverService: serverService, environmentService: environmentService,
	}
	fixture.dependencies.Environments = environmentService
	fixture.dependencies.Servers = serverService
	fixture.dependencies.Census = censusService
	fixture.dependencies.Access = accessService
	fixture.serve(t)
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

func (f *environmentHTTPFixture) serve(t *testing.T) {
	t.Helper()
	var err error
	f.dependencies.Zones, err = dns.NewService(f.serverService, f.zoneOptions)
	if err != nil {
		t.Fatal(err)
	}
	f.httpServer = newHTTPServer(&config.Config{PublicURL: identityHTTPOrigin, HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, f.ctx, f.dependencies)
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
	f.serve(t)
	return actor
}

func (f *environmentHTTPFixture) assertGrantPrincipal(t *testing.T, res *httptest.ResponseRecorder, action audit.Action) {
	t.Helper()
	f.assertAuditEvent(res, action)
	var name string
	err := f.auditDB.QueryRowContext(f.ctx, "SELECT details->>'user_name' FROM audit_events WHERE request_id = $1 AND action = $2", res.Header().Get(httpserver.RequestIDHeader), action).Scan(&name)
	if err != nil || name != f.member.DisplayName {
		t.Fatalf("missing principal name in %s audit: %v", action, err)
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
