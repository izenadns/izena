//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"

	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestEnvironmentAdministrationUsesOpenFGAAndHTTP(t *testing.T) {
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
	directory, err := identity.NewDirectory(pool, []identity.Provider{{ID: "local", Kind: "local"}})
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

	locker, err := locking.NewMutationLocker(pool)
	if err != nil {
		t.Fatalf("locking.NewMutationLocker() error = %v", err)
	}
	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization, directory, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatalf("authz.NewRequestAuthorizer() error = %v", err)
	}
	masterKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("secrets.NewMasterKey() error = %v", err)
	}
	pdnsURL := os.Getenv("IZENA_PDNS_URL")
	pdnsAPIKey := os.Getenv("IZENA_PDNS_API_KEY")
	if pdnsURL == "" || pdnsAPIKey == "" {
		t.Fatal("IZENA_PDNS_URL and IZENA_PDNS_API_KEY must be set for server integration")
	}

	adminID, memberID := uuid.New(), uuid.New()
	admin := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: adminID, Email: fmt.Sprintf("%s@example.test", adminID), NormalizedEmail: fmt.Sprintf("%s@example.test", adminID), DisplayName: "Integration admin", Status: "active"}
	member := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: memberID, Email: fmt.Sprintf("%s@example.test", memberID), NormalizedEmail: fmt.Sprintf("%s@example.test", memberID), DisplayName: "Integration member", Status: "active"}
	for _, user := range []db.UserRecord{admin, member} {
		if _, err := pool.CreateUser(ctx, user); err != nil {
			t.Fatalf("CreateUser(%s) error = %v", user.ID, err)
		}
	}
	createSession := func(userID uuid.UUID, tokenByte, csrfByte byte) string {
		t.Helper()
		token := bytes.Repeat([]byte{tokenByte}, 32)
		tokenHash := sha256.Sum256(token)
		csrf := bytes.Repeat([]byte{csrfByte}, 32)
		now := time.Now().UTC()
		record := db.SessionRecord{
			TokenHash: tokenHash[:], UserID: userID, CSRFSecret: csrf,
			ExpiresAt: now.Add(2 * time.Hour),
		}
		securityTestBinding(&record)
		generation, err := pool.EnsureBrowserFlow(ctx, record.BrowserFlowHash, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.CreateSessionForBrowserFlow(ctx, record, generation); err != nil {
			t.Fatalf("CreateSessionForBrowserFlow(%s) error = %v", userID, err)
		}
		return base64.RawURLEncoding.EncodeToString(token)
	}
	adminSessionToken := createSession(adminID, 'a', 'c')
	memberSessionToken := createSession(memberID, 'm', 'd')
	sessions, err := session.NewService(pool, pool, directory, masterKey, securityTestOIDC{}, session.Config{AdmissionLocker: locker,
		Authority: securityTestOIDC{}, LoginStateTimeout: 5 * time.Minute, CookieName: "izena_session",
	})
	if err != nil {
		t.Fatalf("session.NewService() error = %v", err)
	}
	mutationLocker := browserMutationLocker{locker: locker, sessions: sessions}
	dnsProvider, err := connectorhost.OpenBundled("izena-connector-powerdns.wasm", connectorhost.HTTPOptions{ActionTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := dnsProvider.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dnsProvider.Close(ctx) })
	registry, err := server.NewRegistry(dnsProvider)
	if err != nil {
		t.Fatal(err)
	}
	serverService, err := server.NewService(pool, requestAuthorizer, authorization, mutationLocker, masterKey, registry)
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
	adminPrincipal := authz.User(adminID.String())
	if err := authorization.Ensure(ctx, adminPrincipal, authz.RelationAdmin, authz.System("global")); err != nil {
		t.Fatalf("Ensure(system admin) error = %v", err)
	}
	t.Cleanup(func() { _ = authorization.Delete(ctx, adminPrincipal, authz.RelationAdmin, authz.System("global")) })

	auditService, err := audit.NewService(pool, requestAuthorizer)
	if err != nil {
		t.Fatalf("audit.NewService() error = %v", err)
	}
	zoneService, err := dns.NewService(serverService, dns.Options{
		Audit:            auditService.Writer(),
		Authorizer:       requestAuthorizer,
		ZoneGrantCleaner: authorization,
		Locker:           mutationLocker,
	})
	if err != nil {
		t.Fatalf("dns.NewService() error = %v", err)
	}
	accessService, err := access.NewService(requestAuthorizer, authorization, pool, mutationLocker, serverService)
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
	httpServer := newHTTPServer(&config.Config{PublicURL: "http://izena.test"}, ctx, dependencies)
	doAs := func(principal authz.Principal, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, method, "http://izena.test"+path, strings.NewReader(body))
		sessionToken := adminSessionToken
		csrf := csrfToken
		if principal.ID == memberID.String() {
			sessionToken = memberSessionToken
			csrf = csrfMemberToken
		}
		request.AddCookie(&http.Cookie{Name: "izena_session", Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: session.DexCookieName, Value: "native-session-proof"})
		request.Header.Set("Origin", "http://izena.test")
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			request.Header.Set(session.CSRFHeaderName, csrf)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		recorder := httptest.NewRecorder()
		httpServer.Handler.ServeHTTP(recorder, request)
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

	t.Run("global administrator lifecycle uses the access service", func(t *testing.T) {
		memberPrincipal := authz.User(memberID.String())
		path := "/api/v1/system/administrators/user/" + memberID.String()
		if response := doAs(memberPrincipal, http.MethodPut, path, ""); response.Code != http.StatusForbidden {
			t.Fatalf("non-administrator grant status = %d, body = %s", response.Code, response.Body.String())
		}
		if response := do(http.MethodDelete, "/api/v1/system/administrators/user/"+adminID.String(), ""); response.Code != http.StatusForbidden {
			t.Fatalf("self-revocation status = %d, body = %s", response.Code, response.Body.String())
		}
		if response := do(http.MethodPut, path, ""); response.Code != http.StatusNoContent {
			t.Fatalf("grant administrator status = %d, body = %s", response.Code, response.Body.String())
		}
		if allowed, err := authorization.Check(ctx, memberPrincipal, authz.RelationAdmin, authz.System("global")); err != nil || !allowed {
			t.Fatalf("granted administrator access = %t, %v", allowed, err)
		}
		response := do(http.MethodGet, "/api/v1/system/administrators", "")
		var administrators []api.GlobalAdministrator
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &administrators) != nil {
			t.Fatalf("list administrators status = %d, body = %s", response.Code, response.Body.String())
		}
		found := false
		for _, administrator := range administrators {
			if administrator.PrincipalId == memberID && administrator.PrincipalName != nil && *administrator.PrincipalName != "" {
				found = true
			}
		}
		if !found {
			t.Fatal("administrator list omitted the granted identity and its display name")
		}
		if response := do(http.MethodDelete, path, ""); response.Code != http.StatusNoContent {
			t.Fatalf("revoke administrator status = %d, body = %s", response.Code, response.Body.String())
		}
		if allowed, err := authorization.Check(ctx, memberPrincipal, authz.RelationAdmin, authz.System("global")); err != nil || allowed {
			t.Fatalf("revoked administrator access = %t, %v", allowed, err)
		}
	})

	createdResponse := do(http.MethodPost, "/api/v1/environments", `{"name":"Integration environment"}`)
	if createdResponse.Code != http.StatusCreated {
		t.Fatalf("create environment status = %d; body = %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createdResponse.Body).Decode(&created); err != nil {
		t.Fatalf("decode environment response: %v", err)
	}
	assertAuditEvent(createdResponse, audit.ActionEnvironmentCreate)
	environmentID := created.ID
	parsedEnvironmentID, err := uuid.Parse(environmentID)
	if err != nil {
		t.Fatalf("created environment id = %q: %v", environmentID, err)
	}
	t.Run("invalid environment text is rejected before persistence", func(t *testing.T) {
		before, err := pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil {
			t.Fatal(err)
		}
		count, err := pool.CountEnvironments(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range []struct{ operation, text string }{
			{"create", "Production\x00DNS"},
			{"rename", "Production\x00DNS"},
			{"search NUL", "Production\x00DNS"},
			{"search invalid UTF-8", "Production\xffDNS"},
		} {
			t.Run(input.operation, func(t *testing.T) {
				var err error
				switch input.operation {
				case "create":
					_, err = environmentService.Create(ctx, adminPrincipal, input.text)
				case "rename":
					_, err = environmentService.Update(ctx, adminPrincipal, parsedEnvironmentID, input.text)
				case "search NUL", "search invalid UTF-8":
					_, err = environmentService.List(ctx, adminPrincipal, input.text, 50, 0)
				}
				if !errors.Is(err, environment.ErrEnvironmentInput) {
					t.Fatalf("%s = %v, want invalid input rather than a database error", input.operation, err)
				}
			})
		}
		if response := do(http.MethodGet, "/api/v1/environments?search=a%FFb", ""); response.Code != http.StatusBadRequest {
			t.Fatalf("malformed UTF-8 search = %d %s, want 400", response.Code, response.Body.String())
		}
		after, err := pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil || after.Name != before.Name || !after.CreatedAt.Equal(before.CreatedAt) || !after.UpdatedAt.Equal(before.UpdatedAt) {
			t.Fatalf("invalid input changed the environment: %+v, %v", after, err)
		}
		if afterCount, err := pool.CountEnvironments(ctx); err != nil || afterCount != count {
			t.Fatalf("invalid input changed the directory count: %d, %v", afterCount, err)
		}
	})
	t.Run("environment updates and audit finalization share the transaction", func(t *testing.T) {
		before, err := pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil {
			t.Fatal(err)
		}
		response := do(http.MethodPatch, "/api/v1/environments/"+environmentID, `{"name":" Renamed environment "}`)
		var updated api.Environment
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &updated) != nil {
			t.Fatalf("rename environment = %d %s", response.Code, response.Body.String())
		}
		if updated.Id != parsedEnvironmentID || updated.Name != "Renamed environment" || !updated.CreatedAt.Equal(before.CreatedAt) {
			t.Fatalf("rename lost environment identity or creation metadata: %+v", updated)
		}
		assertAuditEvent(response, audit.ActionEnvironmentUpdate)
		before, err = pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil {
			t.Fatal(err)
		}

		failingAudit, err := audit.NewService(auditFinalizeFailureStore{pool}, requestAuthorizer)
		if err != nil {
			t.Fatal(err)
		}
		failingDependencies := dependencies
		failingDependencies.Audits = failingAudit
		previousServer := httpServer
		httpServer = newHTTPServer(&config.Config{PublicURL: "http://izena.test"}, ctx, failingDependencies)
		defer func() { httpServer = previousServer }()
		response = do(http.MethodPatch, "/api/v1/environments/"+environmentID, `{"name":"Uncommitted environment"}`)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("failed audit finalization = %d %s", response.Code, response.Body.String())
		}
		after, err := pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil || after.Name != before.Name || !after.UpdatedAt.Equal(before.UpdatedAt) {
			t.Fatalf("audit failure committed the environment update: %+v, %v", after, err)
		}
		var count, failures int
		if err := auditDB.QueryRowContext(ctx, "select count(*), count(*) filter (where status = 'failed') from audit_events where request_id = $1", response.Header().Get(httpserver.RequestIDHeader)).Scan(&count, &failures); err != nil {
			t.Fatal(err)
		}
		if count != 1 || failures != 1 {
			t.Fatalf("failed mutation audit = %d total, %d failed; want one failed event", count, failures)
		}
	})
	missingEnvironment := uuid.NewString()
	missingAccessPath := "/api/v1/environments/" + missingEnvironment
	for _, request := range []struct{ method, path, body string }{
		{http.MethodPatch, "", `{"name":"Missing environment"}`},
		{http.MethodGet, "/grants", ""},
		{http.MethodGet, "/grantable-identities", ""},
		{http.MethodPost, "/grants", fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"owner","scope":"all_zones"}`, memberID)},
	} {
		response := do(request.method, missingAccessPath+request.path, request.body)
		if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), `"code":"environment_not_found"`) {
			t.Fatalf("%s %s for missing environment = %d %s; want 404", request.method, request.path, response.Code, response.Body.String())
		}
	}
	if grants, err := authorization.ReadEnvironmentGrants(ctx, missingEnvironment); err != nil || len(grants) != 0 {
		t.Fatalf("missing environment retained grants: %v, %v", grants, err)
	}
	malformedMutation := do(http.MethodPost, "/api/v1/environments", `{"name":`)
	if malformedMutation.Code != http.StatusBadRequest {
		t.Fatalf("malformed environment mutation status = %d; body = %s", malformedMutation.Code, malformedMutation.Body.String())
	}
	environmentAudit := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/audit-events", "")
	if environmentAudit.Code != http.StatusOK || !strings.Contains(environmentAudit.Body.String(), `"action":"environment.create"`) {
		t.Fatalf("environment audit status = %d; body = %s, want successful environment.create event", environmentAudit.Code, environmentAudit.Body.String())
	}
	systemAudit := do(http.MethodGet, "/api/v1/audit-events", "")
	if systemAudit.Code != http.StatusOK || !strings.Contains(systemAudit.Body.String(), `"action":"environment.create"`) || !strings.Contains(systemAudit.Body.String(), `"status":"failed"`) {
		t.Fatalf("system audit status = %d; body = %s, want successful and failed environment.create events", systemAudit.Code, systemAudit.Body.String())
	}
	unauthorizedEnvironmentAudit := doAs(authz.User(memberID.String()), http.MethodGet, "/api/v1/environments/"+environmentID+"/audit-events", "")
	if unauthorizedEnvironmentAudit.Code != http.StatusForbidden || strings.Contains(unauthorizedEnvironmentAudit.Body.String(), `"action":"environment.create"`) {
		t.Fatalf("unauthorized environment audit status = %d; body = %s, want 403 without event disclosure", unauthorizedEnvironmentAudit.Code, unauthorizedEnvironmentAudit.Body.String())
	}
	t.Cleanup(func() {
		for _, principal := range []authz.Principal{adminPrincipal, authz.User(memberID.String())} {
			for _, relation := range []authz.Relation{authz.RelationOwner, authz.RelationAdmin, authz.RelationOperator, authz.RelationViewer} {
				_ = authorization.Delete(ctx, principal, relation, authz.Environment(environmentID))
			}
		}
		_ = pool.DeleteEnvironment(ctx, parsedEnvironmentID)
	})
	groupName := "Integration operators " + uuid.NewString()
	createdGroup := do(http.MethodPost, "/api/v1/groups", fmt.Sprintf(`{"name":%q,"description":"Operations team"}`, groupName))
	if createdGroup.Code != http.StatusCreated {
		t.Fatalf("create group status = %d; body = %s", createdGroup.Code, createdGroup.Body.String())
	}
	var operators api.Group
	if err := json.Unmarshal(createdGroup.Body.Bytes(), &operators); err != nil {
		t.Fatal(err)
	}
	operatorsPath := "/api/v1/groups/" + operators.Id.String()
	t.Cleanup(func() { _ = groupService.Delete(ctx, adminPrincipal, uuid.UUID(operators.Id)) })
	if response := do(http.MethodPut, operatorsPath+"/members", fmt.Sprintf(`{"user_ids":[%q]}`, memberID)); response.Code != http.StatusOK {
		t.Fatalf("set group members status = %d; body = %s", response.Code, response.Body.String())
	}
	groupGrantPath := "/api/v1/environments/" + environmentID + "/grants"
	if response := do(http.MethodPost, groupGrantPath, fmt.Sprintf(`{"principal_kind":"group","principal_id":%q,"role":"viewer","scope":"all_zones"}`, operators.Id)); response.Code != http.StatusCreated {
		t.Fatalf("grant group access status = %d; body = %s", response.Code, response.Body.String())
	}

	if response := do(http.MethodPost, "/api/v1/groups", fmt.Sprintf(`{"name":%q}`, groupName)); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "A group with that name already exists") {
		t.Fatalf("duplicate group status = %d; body = %s", response.Code, response.Body.String())
	}
	otherGroupName := "Integration auditors " + uuid.NewString()

	createdOtherGroup := do(http.MethodPost, "/api/v1/groups", fmt.Sprintf(`{"name":%q}`, otherGroupName))
	if createdOtherGroup.Code != http.StatusCreated {
		t.Fatalf("create other group status = %d; body = %s", createdOtherGroup.Code, createdOtherGroup.Body.String())
	}
	var auditors api.Group
	if err := json.Unmarshal(createdOtherGroup.Body.Bytes(), &auditors); err != nil {
		t.Fatal(err)
	}
	auditorsPath := "/api/v1/groups/" + auditors.Id.String()
	t.Cleanup(func() { _ = groupService.Delete(ctx, adminPrincipal, uuid.UUID(auditors.Id)) })
	if response := do(http.MethodPatch, auditorsPath, fmt.Sprintf(`{"name":%q}`, groupName)); response.Code != http.StatusConflict {
		t.Fatalf("conflicting group rename status = %d; body = %s", response.Code, response.Body.String())
	}
	for _, expected := range []struct {
		path        string
		name        string
		memberCount int
	}{
		{operatorsPath, groupName, 1},
		{auditorsPath, otherGroupName, 0},
	} {
		response := do(http.MethodGet, expected.path, "")
		var current api.Group
		if response.Code != http.StatusOK {
			t.Fatalf("read group after conflict status = %d; body = %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &current); err != nil {
			t.Fatal(err)
		}
		if current.Name != expected.name || len(current.MemberIds) != expected.memberCount || expected.memberCount == 1 && current.MemberIds[0].String() != memberID.String() {
			t.Fatalf("group changed after conflict: %+v", current)
		}
	}
	grantsAfterConflict := do(http.MethodGet, groupGrantPath, "")
	var groupGrants []api.EnvironmentGrant
	if grantsAfterConflict.Code != http.StatusOK {
		t.Fatalf("list grants after group conflict status = %d; body = %s", grantsAfterConflict.Code, grantsAfterConflict.Body.String())
	}
	if err := json.Unmarshal(grantsAfterConflict.Body.Bytes(), &groupGrants); err != nil {
		t.Fatal(err)
	}
	groupGrantRetained := false
	for _, grant := range groupGrants {
		if grant.PrincipalKind == api.EnvironmentGrantPrincipalKindGroup && grant.PrincipalId == operators.Id && grant.Role == api.EnvironmentRoleViewer && grant.PrincipalName != nil && *grant.PrincipalName == groupName {
			groupGrantRetained = true
		}
	}
	if !groupGrantRetained {
		t.Fatalf("group grant lost after conflict: %+v", groupGrants)
	}
	for _, path := range []string{operatorsPath, auditorsPath} {
		if response := do(http.MethodDelete, path, ""); response.Code != http.StatusNoContent {
			t.Fatalf("delete group status = %d; body = %s", response.Code, response.Body.String())
		}
	}
	fixtureOrigin, err := url.Parse(pdnsURL)
	if err != nil {
		t.Fatalf("parse PowerDNS fixture URL: %v", err)
	}
	var requestsMu sync.Mutex
	var requestMethods []string
	var failingZone string
	var deleteFailure int
	proxy := httputil.NewSingleHostReverseProxy(fixtureOrigin)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestsMu.Lock()
		requestMethods = append(requestMethods, request.Method)
		status := 0
		if request.Method == http.MethodDelete && failingZone != "" && strings.HasSuffix(request.URL.Path, "/zones/"+failingZone) {
			status = deleteFailure
		}
		requestsMu.Unlock()
		if status != 0 {
			writer.WriteHeader(status)
			_, _ = writer.Write([]byte(`{"error":"simulated gateway failure"}`))
			return
		}
		proxy.ServeHTTP(writer, request)
	}))
	t.Cleanup(proxyServer.Close)
	fixtureClient, err := dnsProvider.Connect(connector.ConnectionConfig{
		Settings: map[string]string{"base_url": proxyServer.URL},
		Secrets:  map[string]string{"api_key": pdnsAPIKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	zoneName := "integration-" + uuid.New().String() + "."
	zoneCreate, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodPost, []string{"zones"}, []byte(fmt.Sprintf(`{"name":%q,"kind":"Native","nameservers":[%q]}`, zoneName, "ns1."+zoneName)))
	if err != nil {
		t.Fatalf("create fixture zone: %v", err)
	}
	if zoneCreate.StatusCode != http.StatusCreated && zoneCreate.StatusCode != http.StatusOK {
		t.Fatalf("create fixture zone status = %d", zoneCreate.StatusCode)
	}
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", zoneName}, nil)
	})
	siblingZone := "sibling-" + uuid.NewString() + "."
	if response, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodPost, []string{"zones"}, []byte(fmt.Sprintf(`{"name":%q,"kind":"Native","nameservers":[%q]}`, siblingZone, "ns1."+siblingZone))); err != nil || response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		t.Fatalf("create sibling fixture zone: response=%+v error=%v", response, err)
	}
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", siblingZone}, nil)
	})
	beforeZones, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones"}, nil)
	if err != nil {
		t.Fatalf("read fixture zones before server detach: %v", err)
	}
	missingServers := "/api/v1/environments/" + uuid.NewString() + "/servers"
	if response := do(http.MethodGet, missingServers, ""); response.Code != http.StatusNotFound {
		t.Fatalf("list servers in missing environment: %d, want 404", response.Code)
	}
	catalog := do(http.MethodGet, "/api/v1/server-providers", "")
	var providers []api.ServerProvider
	if catalog.Code != http.StatusOK || json.Unmarshal(catalog.Body.Bytes(), &providers) != nil ||
		len(providers) != 1 || providers[0].Id != "powerdns-authoritative" {
		t.Fatalf("provider catalog status = %d, providers = %d", catalog.Code, len(providers))
	}
	var credentialField *api.ServerProviderField
	for i := range providers[0].Fields {
		if providers[0].Fields[i].Key == "api_key" {
			credentialField = &providers[0].Fields[i]
		}
	}
	if credentialField == nil || !credentialField.Secret || !credentialField.WriteOnly ||
		!credentialField.Editable || credentialField.DefaultValue != nil {
		t.Fatal("provider catalog did not describe a write-only editable credential")
	}
	serversPath := "/api/v1/environments/" + environmentID + "/servers"
	for _, body := range []string{
		`{"name":"invalid","connection":{"provider":"unknown"}}`,
		`{"name":"invalid","connection":{"provider":"powerdns-authoritative","settings":{"base_url":"https://dns.example.test","api_key":"fixture-only"}}}`,
		`{"name":"invalid","base_url":"https://dns.example.test","connection":{"provider":"powerdns-authoritative"}}`,
	} {
		if rejected := do(http.MethodPost, serversPath, body); rejected.Code != http.StatusBadRequest {
			t.Fatalf("invalid provider configuration status = %d, want 400", rejected.Code)
		}
	}
	serverBody := fmt.Sprintf(`{"name":"fixture","connection":{"provider":"powerdns-authoritative","settings":{"base_url":%q},"secrets":{"api_key":%q}}}`, proxyServer.URL, pdnsAPIKey)
	legacyBody := fmt.Sprintf(`{"name":"fixture","base_url":%q,"server_id":"localhost","api_key":%q}`, proxyServer.URL, pdnsAPIKey)
	if response := do(http.MethodPost, serversPath, legacyBody); response.Code != http.StatusBadRequest {
		t.Fatalf("legacy server creation status = %d, want 400", response.Code)
	}
	if response := do(http.MethodPost, missingServers, serverBody); response.Code != http.StatusNotFound {
		t.Fatalf("create server in missing environment: %d, want 404", response.Code)
	}
	serverResponse := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers", serverBody)
	if serverResponse.Code != http.StatusCreated {
		t.Fatalf("create server status = %d; body = %s", serverResponse.Code, serverResponse.Body.String())
	}
	var createdServer struct {
		ID             string  `json:"id"`
		LastTestStatus *string `json:"last_test_status"`
	}
	if err := json.NewDecoder(serverResponse.Body).Decode(&createdServer); err != nil {
		t.Fatalf("decode server response: %v", err)
	}
	createdServerID, err := uuid.Parse(createdServer.ID)
	if err != nil {
		t.Fatalf("created server id = %q: %v", createdServer.ID, err)
	}
	if createdServer.ID == "" || createdServer.LastTestStatus == nil || *createdServer.LastTestStatus != "passed" {
		t.Fatalf("created server = %+v, want a passed initial connection test", createdServer)
	}
	assertAuditEvent(serverResponse, audit.ActionServerCreate)
	if response := do(http.MethodPatch, serversPath+"/"+createdServer.ID, `{"name":"changed","api_key":"request-only-placeholder"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("legacy server update status = %d, want 400", response.Code)
	}
	// Two Izena connections deliberately address the same live PowerDNS zone.
	// A grant on one connection must not authorize the other one.
	otherServer, err := serverService.Create(ctx, adminPrincipal, parsedEnvironmentID, server.CreateInput{
		Name: "same-zone-other-connection", Connection: server.ProviderConfiguration{
			Provider: "powerdns-authoritative", Settings: map[string]string{"base_url": proxyServer.URL},
			Secrets: map[string]string{"api_key": pdnsAPIKey},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	memberPrincipal := authz.User(memberID.String())
	selectedTarget := authz.ZoneTarget{ServerID: createdServer.ID, ZoneID: zoneName}
	grantPath := "/api/v1/environments/" + environmentID + "/grants"
	createGrant := do(http.MethodPost, grantPath, fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":%q}]}`, memberID.String(), createdServer.ID, zoneName))
	if createGrant.Code != http.StatusCreated {
		t.Fatalf("create selected-zone grant through public API = %d, want 201; %s", createGrant.Code, createGrant.Body.String())
	}
	assertAuditEvent(createGrant, audit.ActionEnvironmentGrantCreate)
	var auditedPrincipalName string
	if err := auditDB.QueryRowContext(ctx, "select details->>'user_name' from audit_events where request_id = $1 and action = $2", createGrant.Header().Get(httpserver.RequestIDHeader), audit.ActionEnvironmentGrantCreate).Scan(&auditedPrincipalName); err != nil || auditedPrincipalName != member.DisplayName {
		t.Fatalf("created grant audit name = %q, err = %v", auditedPrincipalName, err)
	}
	listGrants := do(http.MethodGet, grantPath, "")
	var publicGrants []api.EnvironmentGrant
	if listGrants.Code != http.StatusOK {
		t.Fatalf("list grants = %d", listGrants.Code)
	}
	if err := json.Unmarshal(listGrants.Body.Bytes(), &publicGrants); err != nil {
		t.Fatal(err)
	}
	foundPair := false
	for _, grant := range publicGrants {
		if grant.PrincipalId.String() == memberID.String() && grant.Scope == api.SelectedZones && len(grant.ZoneTargets) == 1 && grant.ZoneTargets[0].ServerId.String() == selectedTarget.ServerID && grant.ZoneTargets[0].ZoneId == zoneName {
			foundPair = true
		}
	}
	if !foundPair {
		t.Fatal("public grant listing lost the selected server/zone pair")
	}
	t.Cleanup(func() {
		_ = authorization.DeleteEnvironmentGrant(ctx, memberPrincipal, authz.RelationAdmin, environmentID, []authz.ZoneTarget{selectedTarget})
	})
	discoveryServerPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID
	capabilitiesPath := discoveryServerPath + "/capabilities"
	discovery := do(http.MethodGet, capabilitiesPath, "")
	var discovered api.ServerCapabilities
	if discovery.Code != http.StatusOK || json.Unmarshal(discovery.Body.Bytes(), &discovered) != nil ||
		discovered.Provider != "powerdns-authoritative" || len(discovered.ZoneKinds) != 3 || !discovered.CustomRecordTypes {
		t.Fatalf("server capabilities = %d, %+v", discovery.Code, discovered)
	}
	if response := doAs(memberPrincipal, http.MethodGet, capabilitiesPath, ""); response.Code != http.StatusNotFound {
		t.Fatalf("selected-zone principal server capabilities = %d, want 404", response.Code)
	}
	selectedPath := discoveryServerPath + "/zones/" + zoneName
	var selectedZone api.Zone
	if response := doAs(memberPrincipal, http.MethodGet, selectedPath, ""); response.Code != http.StatusOK ||
		json.Unmarshal(response.Body.Bytes(), &selectedZone) != nil || selectedZone.Capabilities == nil ||
		!selectedZone.Capabilities.Dnssec.Inspect || len(selectedZone.Capabilities.RecordTypes) == 0 {
		t.Fatalf("selected zone read = %d, capabilities = %+v", response.Code, selectedZone.Capabilities)
	}
	// Parent reads and standard inventories expose only the granted hierarchy.
	assertHierarchy := func(t *testing.T, request func(string) *httptest.ResponseRecorder, serverCount int, serverRole, zoneRole string, exactZone bool) {
		t.Helper()
		for _, path := range []string{"/api/v1/environments/" + environmentID, "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID} {
			response := request(path)
			if response.Code != http.StatusOK {
				t.Fatalf("ancestor GET %s = %d; %s", path, response.Code, response.Body.String())
			}
		}
		environmentList := request("/api/v1/environments?limit=1")
		var visibleEnvironments api.EnvironmentPage
		if environmentList.Code != http.StatusOK {
			t.Fatalf("environment discovery = %d; %s", environmentList.Code, environmentList.Body.String())
		}
		if err := json.Unmarshal(environmentList.Body.Bytes(), &visibleEnvironments); err != nil {
			t.Fatal(err)
		}
		if visibleEnvironments.Total != 1 || len(visibleEnvironments.Items) != 1 || visibleEnvironments.Items[0].Id.String() != environmentID {
			t.Fatalf("environment discovery leaked siblings or lost parent: %+v", visibleEnvironments)
		}
		response := request("/api/v1/environments/" + environmentID + "/servers?limit=1")
		var servers api.ServerPage
		if response.Code != http.StatusOK {
			t.Fatalf("server discovery = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &servers); err != nil {
			t.Fatal(err)
		}
		if servers.Total != int64(serverCount) || len(servers.Items) != 1 {
			t.Fatalf("filtered server page = %+v, want one row of %d", servers, serverCount)
		}
		serverRead := request("/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID)
		var parent api.Server
		if err := json.Unmarshal(serverRead.Body.Bytes(), &parent); err != nil {
			t.Fatal(err)
		}
		if serverRole == "" && parent.Role != nil || serverRole != "" && (parent.Role == nil || string(*parent.Role) != serverRole) {
			t.Fatalf("parent server role = %v, want %q", parent.Role, serverRole)
		}
		response = request("/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones")
		var zones []api.Zone
		if response.Code != http.StatusOK {
			t.Fatalf("zone discovery = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &zones); err != nil {
			t.Fatal(err)
		}
		found, foundSibling := false, false
		for _, zone := range zones {
			if zone.Id == siblingZone {
				foundSibling = true
			}
			if zone.Id == zoneName {
				found = true
				if zone.Role == nil || string(*zone.Role) != zoneRole {
					t.Fatalf("zone effective role = %v, want %s", zone.Role, zoneRole)
				}
			}
		}
		if !found || exactZone && len(zones) != 1 || !exactZone && !foundSibling {
			t.Fatalf("zone discovery = %+v, exact=%t", zones, exactZone)
		}
		response = request(selectedPath)
		var selected api.Zone
		if response.Code != http.StatusOK {
			t.Fatalf("selected zone read = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &selected); err != nil {
			t.Fatal(err)
		}
		if selected.Role == nil || string(*selected.Role) != zoneRole {
			t.Fatalf("selected zone role = %v, want %s", selected.Role, zoneRole)
		}
		if serverCount == 1 {
			response = request("/api/v1/environments/" + environmentID + "/servers?limit=1&offset=1")
			if response.Code != http.StatusOK {
				t.Fatalf("filtered server offset = %d; %s", response.Code, response.Body.String())
			}
			if err := json.Unmarshal(response.Body.Bytes(), &servers); err != nil {
				t.Fatal(err)
			}
			if servers.Total != 1 || len(servers.Items) != 0 {
				t.Fatalf("filtered server offset leaked a sibling: %+v", servers)
			}
			if response = request("/api/v1/environments/" + environmentID + "/servers/" + otherServer.ID.String()); response.Code != http.StatusForbidden && response.Code != http.StatusNotFound {
				t.Fatalf("sibling server = %d, want denied", response.Code)
			}
		}
	}
	assertHierarchy(t, func(path string) *httptest.ResponseRecorder {
		return doAs(memberPrincipal, http.MethodGet, path, "")
	}, 1, "", "admin", true)
	for _, scope := range []struct {
		name             string
		serverID, zoneID string
		serverCount      int
		serverRole       string
	}{
		{name: "environment", serverCount: 2, serverRole: "viewer"},
		{name: "server", serverID: createdServer.ID, serverCount: 1, serverRole: "viewer"},
		{name: "zone", serverID: createdServer.ID, zoneID: zoneName, serverCount: 1},
	} {
		t.Run("personal credential "+scope.name, func(t *testing.T) {
			credential := adminPrincipal
			credential.CredentialID = uuid.NewString()
			grants, err := json.Marshal([]authz.CredentialGrant{{EnvironmentID: environmentID, ServerID: scope.serverID, ZoneID: scope.zoneID, Role: authz.RelationViewer}})
			if err != nil {
				t.Fatal(err)
			}
			tokenID := uuid.MustParse(credential.CredentialID)
			if _, err := pool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive, ID: tokenID, UserID: adminID, Name: "scoped", CreatedAt: time.Now(), Grants: grants}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.DeleteAPIToken(ctx, tokenID) })
			deps := dependencies
			deps.Bearer = securityTestBearer{principal: credential}
			app := newHTTPServer(&config.Config{PublicURL: "http://izena.test"}, ctx, deps)
			assertHierarchy(t, func(path string) *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://izena.test"+path, nil)
				request.Header.Set("Authorization", "Bearer integration-credential")
				response := httptest.NewRecorder()
				app.Handler.ServeHTTP(response, request)
				return response
			}, scope.serverCount, scope.serverRole, "viewer", scope.zoneID != "")
		})
	}
	requestsMu.Lock()
	beforeWrongConnection := len(requestMethods)
	requestsMu.Unlock()
	otherPath := "/api/v1/environments/" + environmentID + "/servers/" + otherServer.ID.String() + "/zones/" + zoneName
	for _, operation := range []struct{ method, suffix, body string }{
		{http.MethodGet, "", ""},
		{http.MethodPatch, "", `{"kind":"primary"}`},
		{http.MethodDelete, "", ""},
		{http.MethodGet, "/dnssec", ""},
		{http.MethodPost, "/actions/notify", ""},
	} {
		response := doAs(memberPrincipal, operation.method, otherPath+operation.suffix, operation.body)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s on wrong connection = %d, want 403", operation.method+operation.suffix, response.Code)
		}
	}
	requestsMu.Lock()
	wrongConnectionCalls := len(requestMethods) - beforeWrongConnection
	requestsMu.Unlock()
	if wrongConnectionCalls != 0 {
		t.Fatalf("denied connection made %d upstream calls", wrongConnectionCalls)
	}
	deleteGrant := do(http.MethodDelete, grantPath+"/user/"+memberID.String()+"/admin", "")
	if deleteGrant.Code != http.StatusNoContent {
		t.Fatalf("delete selected grant through public API = %d, want 204", deleteGrant.Code)
	}
	t.Run("zone deletion retires grants on other registrations", func(t *testing.T) {
		name := "alias-delete-" + uuid.NewString() + "."
		nameservers := []string{"ns1." + name}
		zone, err := zoneService.CreateZone(ctx, adminPrincipal, parsedEnvironmentID, createdServerID, dns.ZoneCreateInput{
			Name: name, Kind: "native", Settings: map[string][]string{"nameservers": nameservers},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = zoneService.DeleteZone(ctx, adminPrincipal, parsedEnvironmentID, createdServerID, zone.ID) })
		targets := []authz.ZoneTarget{
			{ServerID: createdServer.ID, ZoneID: zone.ID},
			{ServerID: otherServer.ID.String(), ZoneID: zone.ID},
		}
		if err := authorization.EnsureEnvironmentGrant(ctx, memberPrincipal, authz.RelationOperator, environmentID, targets); err != nil {
			t.Fatal(err)
		}
		response := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+zone.ID, "")
		if response.Code != http.StatusNoContent {
			t.Fatalf("zone deletion = %d, body = %s", response.Code, response.Body.String())
		}
		grants, err := authorization.ReadPrincipalEnvironmentGrants(ctx, memberPrincipal, environmentID)
		if err != nil || len(grants) != 0 {
			t.Fatalf("deleted zone grants = %v, %v", grants, err)
		}
	})
	if err := serverService.Delete(ctx, adminPrincipal, parsedEnvironmentID, otherServer.ID); err != nil {
		t.Fatal(err)
	}
	zoneListResponse := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", "")
	if zoneListResponse.Code != http.StatusOK || !strings.Contains(zoneListResponse.Body.String(), zoneName) {
		t.Fatalf("list zones status = %d; body = %s", zoneListResponse.Code, zoneListResponse.Body.String())
	}
	zoneResponse := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+zoneName, "")
	if zoneResponse.Code != http.StatusOK || !strings.Contains(zoneResponse.Body.String(), `"rrsets"`) {
		t.Fatalf("get zone status = %d; body = %s", zoneResponse.Code, zoneResponse.Body.String())
	}
	mutationNative := "mutation-native-" + uuid.New().String() + "."
	mutationPrimary := "mutation-primary-" + uuid.New().String() + "."
	mutationSecondary := "mutation-secondary-" + uuid.New().String() + "."
	mutationZones := []string{mutationNative, mutationPrimary, mutationSecondary}
	t.Cleanup(func() {
		for _, name := range mutationZones {
			_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", name}, nil)
		}
	})
	createMutationZone := func(name, kind, nameservers string) *httptest.ResponseRecorder {
		t.Helper()
		key := "nameservers"
		if kind == "secondary" {
			key = "transfer_primaries"
		}
		response := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", fmt.Sprintf(`{"name":%q,"kind":%q,"settings":{%q:[%q]}}`, name, kind, key, nameservers))
		if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), name) || !strings.Contains(response.Body.String(), fmt.Sprintf(`"kind":%q`, kind)) {
			t.Fatalf("create %s zone status = %d; body = %s", kind, response.Code, response.Body.String())
		}
		assertAuditEvent(response, audit.ActionZoneCreate)
		return response
	}
	createMutationZone(mutationNative, "native", "ns1."+mutationNative)
	var nativeCreateAuditCount int
	if err := auditDB.QueryRowContext(ctx, "select count(*) from audit_events where server_id = $1 and action = $2 and resource_id = $3", createdServerID, audit.ActionZoneCreate, mutationNative).Scan(&nativeCreateAuditCount); err != nil {
		t.Fatalf("count native zone audit events: %v", err)
	}
	if nativeCreateAuditCount != 1 {
		t.Fatalf("native zone audit events = %d, want exactly one service-owned event", nativeCreateAuditCount)
	}
	createMutationZone(mutationPrimary, "primary", "ns1."+mutationPrimary)
	createMutationZone(mutationSecondary, "secondary", "192.0.2.53")
	for _, target := range []struct{ id, kind string }{{mutationNative, "Native"}, {mutationPrimary, "Master"}, {mutationSecondary, "Slave"}} {
		requestsMu.Lock()
		before := len(requestMethods)
		requestsMu.Unlock()
		response := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+target.id, `{"kind":"secondary"}`)
		if target.id == mutationSecondary {
			if response.Code != http.StatusOK {
				t.Fatalf("keep secondary = %d", response.Code)
			}
		} else if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "requires transfer primaries") {
			t.Fatalf("kind-only secondary conversion = %d, want documented rejection", response.Code)
		}
		if target.id == mutationSecondary {
			assertAuditEvent(response, audit.ActionZoneUpdate)
		} else {
			var status, errorCode string
			if err := auditDB.QueryRowContext(ctx, "select status, error_code from audit_events where request_id = $1 and action = $2", response.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneUpdate).Scan(&status, &errorCode); err != nil || status != string(audit.StatusFailed) || errorCode != "dns_provider_unsupported" {
				t.Fatalf("rejected transition audit status/code = %q/%q, %v", status, errorCode, err)
			}
		}
		requestsMu.Lock()
		for _, method := range requestMethods[before:] {
			if method != http.MethodGet {
				t.Errorf("secondary kind-only operation made upstream %s", method)
			}
		}
		requestsMu.Unlock()
		upstream, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones", target.id}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var authoritative struct {
			Kind    string   `json:"kind"`
			Masters []string `json:"masters"`
		}
		if err := json.Unmarshal(upstream.Body, &authoritative); err != nil {
			t.Fatal(err)
		}
		if authoritative.Kind != target.kind {
			t.Fatalf("upstream kind = %s, want %s", authoritative.Kind, target.kind)
		}
		if target.id == mutationSecondary && (len(authoritative.Masters) != 1 || authoritative.Masters[0] != "192.0.2.53") {
			t.Fatal("unchanged secondary lost transfer primaries")
		}
	}
	rrsetName := "www." + mutationNative
	neighborRRsetName := "txt." + mutationNative
	replaceRRsetPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones/" + mutationNative + "/rrsets"
	firstReplacement := fmt.Sprintf(`{"name":%q,"type":"A","ttl":300,"records":[{"content":"192.0.2.1","disabled":false},{"content":"192.0.2.2","disabled":false}],"comments":[]}`, rrsetName)
	if response := do(http.MethodPut, replaceRRsetPath, firstReplacement); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ttl":300`) {
		t.Fatalf("first RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	neighborReplacement := fmt.Sprintf(`{"name":%q,"type":"TXT","ttl":300,"records":[{"content":"\"neighbor\"","disabled":false}],"comments":[]}`, neighborRRsetName)
	if response := do(http.MethodPut, replaceRRsetPath, neighborReplacement); response.Code != http.StatusOK {
		t.Fatalf("neighbor RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	secondReplacement := fmt.Sprintf(`{"name":%q,"type":"A","ttl":120,"records":[{"content":"192.0.2.2","disabled":false}],"comments":[]}`, rrsetName)
	if response := do(http.MethodPut, replaceRRsetPath, secondReplacement); response.Code != http.StatusOK {
		t.Fatalf("second RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	updatedZone := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, "")
	if updatedZone.Code != http.StatusOK {
		t.Fatalf("read replaced zone status = %d; body = %s", updatedZone.Code, updatedZone.Body.String())
	}
	var updatedZoneBody struct {
		RRsets []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			TTL     int64  `json:"ttl"`
			Records []struct {
				Content string `json:"content"`
			} `json:"records"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(updatedZone.Body.Bytes(), &updatedZoneBody); err != nil {
		t.Fatalf("decode replaced zone: %v", err)
	}
	var foundA, foundTXT bool
	for _, rrset := range updatedZoneBody.RRsets {
		switch {
		case rrset.Name == rrsetName && rrset.Type == "A":
			foundA = true
			if rrset.TTL != 120 || len(rrset.Records) != 1 || rrset.Records[0].Content != "192.0.2.2" {
				t.Fatalf("replaced A RRset = %+v", rrset)
			}
		case rrset.Name == neighborRRsetName && rrset.Type == "TXT":
			foundTXT = true
		}
	}
	if !foundA || !foundTXT {
		t.Fatalf("zone RRsets = %+v, want replaced A and neighboring TXT", updatedZoneBody.RRsets)
	}
	unauthorized := authz.User(memberID.String())
	requestsMu.Lock()
	requestCountBeforeUnauthorizedRRsetReplace := len(requestMethods)
	requestsMu.Unlock()
	// Zone checks deny before loading the target, unlike hidden server lookups.
	// A denial must not disclose existence or contact PowerDNS.
	if response := doAs(unauthorized, http.MethodPut, replaceRRsetPath, secondReplacement); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetReplace {
		t.Fatalf("unauthorized RRset replacement made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedRRsetReplace, len(requestMethods))
	}
	requestsMu.Unlock()
	if conflict := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", fmt.Sprintf(`{"name":%q,"kind":"native"}`, mutationNative)); conflict.Code != http.StatusConflict {
		t.Fatalf("duplicate zone status = %d; body = %s", conflict.Code, conflict.Body.String())
	}
	updatedMutationZone := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, `{"kind":"primary"}`)
	if updatedMutationZone.Code != http.StatusOK || !strings.Contains(updatedMutationZone.Body.String(), `"kind":"primary"`) {
		t.Fatalf("update zone status = %d; body = %s", updatedMutationZone.Code, updatedMutationZone.Body.String())
	}
	assertAuditEvent(updatedMutationZone, audit.ActionZoneUpdate)
	requestsMu.Lock()
	requestCountBeforeUnauthorizedDelete := len(requestMethods)
	requestsMu.Unlock()
	if response := doAs(unauthorized, http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, ""); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized delete status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedDelete {
		t.Fatalf("unauthorized delete made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedDelete, len(requestMethods))
	}
	requestsMu.Unlock()
	requestsMu.Lock()
	requestCountBeforeUnauthorizedRRsetDelete := len(requestMethods)
	requestsMu.Unlock()
	if response := doAs(unauthorized, http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized RRset delete status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("unauthorized RRset delete made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedRRsetDelete, len(requestMethods))
	}
	requestsMu.Unlock()
	for _, operation := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/rrsets", secondReplacement},
		{http.MethodDelete, "", ""},
		{http.MethodDelete, "/rrsets?name=" + url.QueryEscape(rrsetName) + "&type=A", ""},
	} {
		missingPath := "/api/v1/environments/" + environmentID + "/servers/" + uuid.NewString() + "/zones/missing.example." + operation.path
		if response := doAs(unauthorized, operation.method, missingPath, operation.body); response.Code != http.StatusForbidden {
			t.Fatalf("unauthorized missing-target mutation status = %d, want the same denial as an existing target", response.Code)
		}
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("unauthorized missing-target mutations contacted PowerDNS")
	}
	requestsMu.Unlock()
	otherEnvironment, err := environmentService.Create(ctx, adminPrincipal, "Other mutation environment")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = environmentService.Delete(ctx, adminPrincipal, otherEnvironment.ID) })
	for _, target := range []struct {
		name          string
		environmentID string
		serverID      string
	}{
		{"missing server", environmentID, uuid.NewString()},
		{"cross-environment server", otherEnvironment.ID.String(), createdServer.ID},
	} {
		for _, operation := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodDelete, "/rrsets?name=" + url.QueryEscape(rrsetName) + "&type=A", ""},
			{http.MethodPatch, "", `{"kind":"native"}`},
		} {
			t.Run(target.name+"/"+operation.method, func(t *testing.T) {
				path := "/api/v1/environments/" + target.environmentID + "/servers/" + target.serverID + "/zones/" + mutationNative + operation.path
				if response := do(operation.method, path, operation.body); response.Code != http.StatusNotFound {
					t.Fatalf("mutation status = %d; body = %s, want 404", response.Code, response.Body.String())
				}
			})
		}
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("missing or cross-environment server mutations contacted PowerDNS")
	}
	requestsMu.Unlock()
	if response := do(http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusNoContent {
		t.Fatalf("RRset delete status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetDelete)
	}
	if response := do(http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusNoContent {
		t.Fatalf("repeated RRset delete status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetDelete)
	}
	deletedRRsetZone := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, "")
	if deletedRRsetZone.Code != http.StatusOK || strings.Contains(deletedRRsetZone.Body.String(), `"name":"`+rrsetName+`"`) || !strings.Contains(deletedRRsetZone.Body.String(), `"name":"`+neighborRRsetName+`"`) {
		t.Fatalf("zone after RRset delete status = %d; body = %s", deletedRRsetZone.Code, deletedRRsetZone.Body.String())
	}
	recoveryZone := "recovery-" + uuid.NewString() + "."
	createMutationZone(recoveryZone, "native", "ns1."+recoveryZone)
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", recoveryZone}, nil)
	})
	recoveryPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones/" + recoveryZone
	recoveryTarget := authz.ZoneTarget{ServerID: createdServer.ID, ZoneID: recoveryZone}
	t.Cleanup(func() {
		_ = authorization.DeleteEnvironmentGrant(ctx, memberPrincipal, authz.RelationOperator, environmentID, []authz.ZoneTarget{recoveryTarget})
	})
	if err := authorization.EnsureEnvironmentGrant(ctx, memberPrincipal, authz.RelationOperator, environmentID, []authz.ZoneTarget{recoveryTarget}); err != nil {
		t.Fatal(err)
	}
	requestsMu.Lock()
	failingZone, deleteFailure = recoveryZone, http.StatusServiceUnavailable
	requestsMu.Unlock()
	response := do(http.MethodDelete, recoveryPath, "")
	requestsMu.Lock()
	failingZone, deleteFailure = "", 0
	requestsMu.Unlock()
	if response.Code != http.StatusBadGateway {
		t.Fatalf("upstream deletion failure = %d, want 502", response.Code)
	}
	if denied := doAs(memberPrincipal, http.MethodGet, recoveryPath, ""); denied.Code != http.StatusForbidden {
		t.Fatalf("failed deletion left selected-zone access active: %d", denied.Code)
	}
	if _, err := fixtureClient.GetZone(ctx, recoveryZone); err != nil {
		t.Fatalf("fault did not retain upstream zone: %v", err)
	}
	if response := do(http.MethodDelete, recoveryPath, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete retained upstream zone = %d, want 204", response.Code)
	}
	if _, err := fixtureClient.GetZone(ctx, recoveryZone); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("zone should actually be gone: %v", err)
	}
	if allowed, err := authorization.CheckZone(ctx, memberPrincipal, authz.RelationViewer, environmentID, recoveryTarget); err != nil || allowed {
		t.Fatalf("deleted zone regained stale grants: %t, %v", allowed, err)
	}
	for _, name := range mutationZones {
		deletedMutationZone := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+name, "")
		if deletedMutationZone.Code != http.StatusNoContent {
			t.Fatalf("delete zone %s status = %d; body = %s", name, deletedMutationZone.Code, deletedMutationZone.Body.String())
		}
		assertAuditEvent(deletedMutationZone, audit.ActionZoneDelete)
		var auditedZoneName string
		if err := auditDB.QueryRowContext(ctx, "select details->>'zone_name' from audit_events where request_id = $1 and action = $2", deletedMutationZone.Header().Get(httpserver.RequestIDHeader), string(audit.ActionZoneDelete)).Scan(&auditedZoneName); err != nil || auditedZoneName != name {
			t.Fatalf("deleted zone audit name = %q, err=%v; want %q", auditedZoneName, err, name)
		}
		if deleted := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+name, ""); deleted.Code != http.StatusNotFound {
			t.Fatalf("deleted zone %s lookup status = %d; body = %s", name, deleted.Code, deleted.Body.String())
		}
	}
	if response := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers", ""); response.Code != http.StatusOK {
		t.Fatalf("list servers status = %d; body = %s", response.Code, response.Body.String())
	}
	serverPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID
	for _, patch := range []string{`{"base_url":"https://different.example.test","api_key":"replacement"}`, `{"server_id":"other"}`} {
		if response := do(http.MethodPatch, serverPath, patch); response.Code != http.StatusBadRequest {
			t.Fatalf("replace connection target = %d %s; want 400", response.Code, response.Body.String())
		}
	}
	if response := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/test", ""); response.Code != http.StatusOK {
		t.Fatalf("test server status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerTest)
	}
	if response := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, fmt.Sprintf(`{"connection":{"provider":"powerdns-authoritative","secrets":{"api_key":%q}}}`, pdnsAPIKey)); response.Code != http.StatusOK {
		t.Fatalf("rotate server key status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerUpdate)
	}
	readServer := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, "")
	if readServer.Code != http.StatusOK {
		t.Fatal("read server after key rotation failed")
	}
	var publicServer map[string]json.RawMessage
	if err := json.Unmarshal(readServer.Body.Bytes(), &publicServer); err != nil {
		t.Fatal("invalid public server response")
	}
	if _, exposed := publicServer["api_key"]; exposed || strings.Contains(readServer.Body.String(), pdnsAPIKey) {
		t.Fatal("public server response exposed a PowerDNS credential")
	}
	if err := authorization.EnsureEnvironmentGrant(ctx, memberPrincipal, authz.RelationViewer, environmentID, nil); err != nil {
		t.Fatal(err)
	}
	revoke := do(http.MethodDelete, grantPath+"/user/"+memberID.String()+"/viewer", "")
	if revoke.Code != http.StatusNoContent {
		t.Fatalf("delete environment grant = %d; %s", revoke.Code, revoke.Body.String())
	}
	assertAuditEvent(revoke, audit.ActionEnvironmentGrantDelete)
	if err := auditDB.QueryRowContext(ctx, "select details->>'user_name' from audit_events where request_id = $1 and action = $2", revoke.Header().Get(httpserver.RequestIDHeader), audit.ActionEnvironmentGrantDelete).Scan(&auditedPrincipalName); err != nil || auditedPrincipalName != member.DisplayName {
		t.Fatalf("deleted grant audit name = %q, err = %v", auditedPrincipalName, err)
	}
	if err := authorization.EnsureEnvironmentGrant(ctx, memberPrincipal, authz.RelationAdmin, environmentID, []authz.ZoneTarget{selectedTarget}); err != nil {
		t.Fatal(err)
	}
	requestsMu.Lock()
	requestCountBeforeDetach := len(requestMethods)
	requestsMu.Unlock()
	if response := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, ""); response.Code != http.StatusNoContent {
		t.Fatalf("detach server status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerDetach)
	}
	grants, err := authorization.ReadPrincipalEnvironmentGrants(ctx, memberPrincipal, environmentID)
	if err != nil || len(grants) != 0 {
		t.Fatalf("detached connection retained selected-zone grants: %v, %v", grants, err)
	}
	removed, err := authorization.DeleteServerZoneGrants(ctx, environmentID, createdServer.ID)
	if err != nil || removed {
		t.Fatalf("detached connection left authorization data: %v", err)
	}
	requestsMu.Lock()
	detachRequests := append([]string(nil), requestMethods[requestCountBeforeDetach:]...)
	requestsMu.Unlock()
	for _, method := range detachRequests {
		if method != http.MethodGet {
			t.Fatalf("PowerDNS received %s during server detach; requests = %v", method, detachRequests)
		}
	}
	if response := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, ""); response.Code != http.StatusNotFound {
		t.Fatalf("get detached server status = %d; body = %s", response.Code, response.Body.String())
	}
	afterZones, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones"}, nil)
	if err != nil {
		t.Fatalf("read fixture zones after server detach: %v", err)
	}
	if !bytes.Equal(beforeZones.Body, afterZones.Body) {
		t.Fatalf("fixture zones changed during server detach: before=%s after=%s", beforeZones.Body, afterZones.Body)
	}
	if response := do(http.MethodGet, "/api/v1/environments", ""); response.Code != http.StatusOK {
		t.Fatalf("list environments status = %d; body = %s", response.Code, response.Body.String())
	}
	if response := do(http.MethodDelete, "/api/v1/environments/"+environmentID, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete environment status = %d; body = %s", response.Code, response.Body.String())
	}
}

type auditFinalizeFailureStore struct{ *db.Pool }

func (auditFinalizeFailureStore) FinalizeAuditEvent(context.Context, uuid.UUID, db.AuditEventFinalization) (db.AuditEventRecord, error) {
	return db.AuditEventRecord{}, audit.ErrAuditFinalization
}

type powerDNSFixtureResponse struct {
	StatusCode int
	Body       []byte
}

func requestPowerDNSFixture(ctx context.Context, base, key, method string, parts []string, payload []byte) (powerDNSFixtureResponse, error) {
	endpoint := base + "/api/v1/servers/localhost"
	for _, part := range parts {
		endpoint += "/" + url.PathEscape(part)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return powerDNSFixtureResponse{}, err
	}
	request.Header.Set("X-API-Key", key)
	if len(payload) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return powerDNSFixtureResponse{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return powerDNSFixtureResponse{}, fmt.Errorf("PowerDNS fixture status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	return powerDNSFixtureResponse{StatusCode: response.StatusCode, Body: body}, err
}
