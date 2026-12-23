//go:build integration

package main

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

// Interrupt a request immediately after a real authorization check.
type fixtureAccess struct {
	browserMutationLocker
	before func(context.Context) error
}

func (a *fixtureAccess) WithDNSAccess(ctx context.Context, actor authz.Principal, check func(context.Context) error) error {
	if a.before != nil {
		if err := a.before(ctx); err != nil {
			return err
		}
	}
	return a.browserMutationLocker.WithDNSAccess(ctx, actor, check)
}

type environmentHTTPFixture struct {
	dnsAccess *fixtureAccess
	reports   *census.Reports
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
	reports := census.NewReports(pool, masterKey, true)
	dnsAccess := &fixtureAccess{browserMutationLocker: mutationLocker}
	serverService, err := server.NewService(pool, requestAuthorizer, authorization, dnsAccess, masterKey, masterKey, registry, reports)
	if err != nil {
		t.Fatalf("server.NewService() error = %v", err)
	}
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, mutationLocker)
	if err != nil {
		t.Fatalf("environment.NewEnvironmentService() error = %v", err)
	}
	zoneService, err := dns.NewService(serverService, dns.Options{EditKey: masterKey,
		Dispatches:       pool,
		Audit:            identityFixture.dependencies.Audits.Writer(),
		ZoneGrantCleaner: authorization,
	})
	if err != nil {
		t.Fatal(err)
	}
	censusService, err := census.NewService(reports, pool, censusAccess{requestAuthorizer, sessions}, authorization)
	if err != nil {
		t.Fatal(err)
	}
	accessService, err := access.NewService(requestAuthorizer, authorization, pool, mutationLocker, serverService, reports)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &environmentHTTPFixture{
		identityHTTPFixture: identityFixture,
		dnsAccess:           dnsAccess, reports: reports,
		serverService: serverService, environmentService: environmentService,
	}
	fixture.dependencies.Environments = environmentService
	fixture.dependencies.Servers = serverService
	fixture.dependencies.Census = censusService
	fixture.dependencies.Access = accessService
	fixture.dependencies.Zones = zoneService
	fixture.serve()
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

func (f *environmentHTTPFixture) serve() {
	f.httpServer = newHTTPServer(&config.Config{PublicURL: identityHTTPOrigin, HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, f.ctx, f.dependencies)
}
