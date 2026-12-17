//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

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
	dnsAccess          *fixtureAccess
	reports            *census.Reports
	ctx                context.Context
	adminContext       context.Context
	pool               *db.Pool
	auditDB            *sql.DB
	adminPrincipal     authz.Principal
	member             db.UserRecord
	authorization      *authz.RelationshipAdapter
	serverService      *server.Service
	environmentService *environment.EnvironmentService
	groupService       *group.Service
	dependencies       httpDependencies
	httpServer         *http.Server
	do                 func(string, string, string) *httptest.ResponseRecorder
	doAs               func(authz.Principal, string, string, string) *httptest.ResponseRecorder
	assertAuditEvent   func(*httptest.ResponseRecorder, audit.Action)
}

func newEnvironmentHTTPFixture(t *testing.T, providers ...connector.Provider) *environmentHTTPFixture {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	ctx := context.WithoutCancel(t.Context())
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("db.NewPool() error = %v", err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("pool.Start() error = %v", err)
	}
	t.Cleanup(func() { _ = pool.Close(ctx) })
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	var auditDB *sql.DB
	if location.Engine == connection.SQLite {
		auditDB, err = connection.Open(ctx, location.Directory, connection.ApplicationFile)
		if err != nil {
			t.Fatal("open SQLite audit database")
		}
	} else {
		cfg, err := pgx.ParseConfig(databaseURL)
		if err != nil {
			t.Fatal("configure PostgreSQL audit database")
		}
		cfg.RuntimeParams["search_path"] = "izena"
		auditDB = stdlib.OpenDB(*cfg)
	}
	t.Cleanup(func() { _ = auditDB.Close() })
	directory, err := identity.NewDirectory(pool, []string{"local"})
	if err != nil {
		t.Fatalf("identity.NewDirectory() error = %v", err)
	}
	authorizationRuntime, err := authz.NewRuntime(pool, databaseURL, 20*time.Second, directory)
	if err != nil {
		t.Fatalf("authz.NewRuntime() error = %v", err)
	}
	if err := authorizationRuntime.Start(ctx); err != nil {
		t.Fatalf("authorizationRuntime.Start() error = %v", err)
	}
	t.Cleanup(func() { _ = authorizationRuntime.Close(ctx) })
	authorization, err := authorizationRuntime.Adapter()
	if err != nil {
		t.Fatal(err)
	}

	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, allowsBrowserPrincipal, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatalf("authz.NewRequestAuthorizer() error = %v", err)
	}
	masterKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("secrets.NewMasterKey() error = %v", err)
	}
	adminID, memberID := uuid.New(), uuid.New()
	admin := db.UserRecord{IdentityProvider: "local", ID: adminID, Email: fmt.Sprintf("%s@example.test", adminID), NormalizedEmail: fmt.Sprintf("%s@example.test", adminID), DisplayName: "Integration admin", Status: "active"}
	member := db.UserRecord{IdentityProvider: "local", ID: memberID, Email: fmt.Sprintf("%s@example.test", memberID), NormalizedEmail: fmt.Sprintf("%s@example.test", memberID), DisplayName: "Integration member", Status: "active"}
	for _, user := range []db.UserRecord{admin, member} {
		if _, err := pool.CreateUser(ctx, user); err != nil {
			t.Fatalf("CreateUser(%s) error = %v", user.ID, err)
		}
	}
	nativeSessions := make(map[string]string)
	createSession := func(userID uuid.UUID, csrfByte byte) string {
		t.Helper()
		id, proof := uuid.NewString(), uuid.NewString()
		flowHash := sha256.Sum256([]byte(id))
		if err := pool.CreateSession(ctx, db.SessionRecord{
			DexSessionID: id, UserID: userID, CSRFSecret: bytes.Repeat([]byte{csrfByte}, 32),
			ExpiresAt: time.Now().UTC().Add(2 * time.Hour), BrowserFlowHash: flowHash[:],
		}); err != nil {
			t.Fatalf("CreateSession(%s) error = %v", userID, err)
		}
		nativeSessions[proof] = id
		return proof
	}
	adminSessionProof := createSession(adminID, 'c')
	memberSessionProof := createSession(memberID, 'd')
	sessions, err := session.NewService(pool, directory, securityTestOIDC{sessions: nativeSessions}, session.Config{AdmissionLocker: pool,
		LoginStateTimeout: 5 * time.Minute, CookieName: "izena_session",
	})
	if err != nil {
		t.Fatalf("session.NewService() error = %v", err)
	}
	verifiedAdmin, err := sessions.Current(ctx, adminSessionProof, "")
	if err != nil {
		t.Fatal(err)
	}
	adminContext := session.WithBrowserSession(ctx, verifiedAdmin)
	mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
	registry, err := server.NewRegistry(providers...)
	if err != nil {
		t.Fatal(err)
	}
	dnsAccess := &fixtureAccess{browserMutationLocker: mutationLocker}
	serverService, err := server.NewService(pool, requestAuthorizer, authorization, dnsAccess, masterKey, registry)
	if err != nil {
		t.Fatalf("server.NewService() error = %v", err)
	}
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, mutationLocker)
	if err != nil {
		t.Fatalf("environment.NewEnvironmentService() error = %v", err)
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'c'}, 32))
	csrfMemberToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'d'}, 32))
	t.Cleanup(func() {
		_ = pool.DeleteUser(ctx, adminID)
		_ = pool.DeleteUser(ctx, memberID)
	})
	adminPrincipal := authz.User(adminID)
	if err := authorization.EnsureGlobalAdministrator(ctx, adminPrincipal); err != nil {
		t.Fatalf("EnsureGlobalAdministrator() error = %v", err)
	}
	t.Cleanup(func() { _ = authorization.DeletePrincipalGrants(ctx, adminPrincipal) })

	auditService, err := audit.NewService(pool, requestAuthorizer, authorization.ListEnvironmentPaths)
	if err != nil {
		t.Fatalf("audit.NewService() error = %v", err)
	}
	zoneService, err := dns.NewService(serverService, dns.Options{
		Dispatches:       pool,
		Audit:            auditService.Writer(),
		ZoneGrantCleaner: authorization,
	})
	if err != nil {
		t.Fatalf("dns.NewService() error = %v", err)
	}
	reports := census.NewReports(pool, masterKey, true)
	accessService, err := access.NewService(requestAuthorizer, authorization, pool, mutationLocker, serverService, reports)
	if err != nil {
		t.Fatal(err)
	}
	groupService, err := group.NewService(pool, authorization, requestAuthorizer, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	dependencies := httpDependencies{
		Sessions:     sessions,
		Environments: environmentService,
		Servers:      serverService,
		Zones:        zoneService,
		Audits:       auditService,
		Access:       accessService,
		Groups:       groupService,
		Authorizer:   requestAuthorizer,
	}
	fixture := &environmentHTTPFixture{dnsAccess: dnsAccess, reports: reports, httpServer: newHTTPServer(&config.Config{PublicURL: "http://izena.test", HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, ctx, dependencies)}
	doAs := func(principal authz.Principal, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, method, "http://izena.test"+path, strings.NewReader(body))
		proof := adminSessionProof
		csrf := csrfToken
		if principal.ID == memberID {
			proof = memberSessionProof
			csrf = csrfMemberToken
		}
		request.AddCookie(&http.Cookie{Name: "izena_session", Value: proof})
		request.Header.Set("Origin", "http://izena.test")
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			request.Header.Set(session.CSRFHeaderName, csrf)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		recorder := httptest.NewRecorder()
		fixture.httpServer.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return doAs(adminPrincipal, method, path, body)
	}
	assertAuditEvent := func(response *httptest.ResponseRecorder, action audit.Action) {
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

	fixture.ctx, fixture.adminContext = ctx, adminContext
	fixture.pool, fixture.auditDB = pool, auditDB
	fixture.adminPrincipal, fixture.member, fixture.authorization = adminPrincipal, member, authorization
	fixture.serverService, fixture.environmentService, fixture.groupService = serverService, environmentService, groupService
	fixture.dependencies = dependencies
	fixture.do, fixture.doAs, fixture.assertAuditEvent = do, doAs, assertAuditEvent
	return fixture
}

func (f *environmentHTTPFixture) serve() {
	f.httpServer = newHTTPServer(&config.Config{PublicURL: "http://izena.test", HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, f.ctx, f.dependencies)
}
