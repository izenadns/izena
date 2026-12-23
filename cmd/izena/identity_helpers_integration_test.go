//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
)

const identityHTTPOrigin = "http://izena.test"

type identityHTTPFixture struct {
	ctx            context.Context
	adminContext   context.Context
	pool           *db.Pool
	auditDB        *sql.DB
	adminPrincipal authz.Principal
	member         db.UserRecord
	authorization  *authz.RelationshipAdapter
	dependencies   httpDependencies
	httpServer     *http.Server
	do             func(string, string, string, ...string) *httptest.ResponseRecorder
	doAs           func(authz.Principal, string, string, string, ...string) *httptest.ResponseRecorder
	cachedZone     func(authz.Principal, string) *httptest.ResponseRecorder
}

func newIdentityHTTPFixture(t *testing.T) *identityHTTPFixture {
	t.Helper()
	databaseURL := db.TestDatabaseURL(t)
	ctx := context.WithoutCancel(t.Context())
	pool := dbtest.Open(t, databaseURL, 4)
	auditDB := dbtest.OpenSQL(t, databaseURL)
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
	adminID, memberID := uuid.New(), uuid.New()
	admin := db.UserRecord{IdentityProvider: "local", ID: adminID, Email: fmt.Sprintf("%s@example.test", adminID), NormalizedEmail: fmt.Sprintf("%s@example.test", adminID), DisplayName: "Integration admin", Status: "active"}
	member := db.UserRecord{IdentityProvider: "local", ID: memberID, Email: fmt.Sprintf("%s@example.test", memberID), NormalizedEmail: fmt.Sprintf("%s@example.test", memberID), DisplayName: "Integration member", Status: "active"}
	for _, user := range []db.UserRecord{admin, member} {
		if _, err := pool.CreateUser(ctx, user); err != nil {
			t.Fatalf("CreateUser(%s) error = %v", user.ID, err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(ctx, user.ID) })
	}
	nativeSessions := make(map[string]session.AuthoritySession)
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
		nativeSessions[proof] = session.AuthoritySession{ID: id, AccountID: userID.String(), Provider: "local",
			IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(2 * time.Hour)}
		return proof
	}
	adminSessionProof := createSession(adminID, 'c')
	memberSessionProof := createSession(memberID, 'd')
	sessions, err := session.NewService(pool, directory, &securityTestBrowser{native: nativeSessions}, session.Config{AdmissionLocker: pool,
		LoginStateTimeout: 5 * time.Minute, CookieName: session.BrowserCookieName(identityHTTPOrigin),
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
	csrfToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'c'}, 32))
	csrfMemberToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'d'}, 32))
	adminPrincipal := authz.User(adminID)
	if err := authorization.EnsureGlobalAdministrator(ctx, adminPrincipal); err != nil {
		t.Fatalf("EnsureGlobalAdministrator() error = %v", err)
	}
	t.Cleanup(func() { _ = authorization.DeletePrincipalGrants(ctx, adminPrincipal) })

	auditService, err := audit.NewService(pool, requestAuthorizer, authorization.ListEnvironmentPaths)
	if err != nil {
		t.Fatalf("audit.NewService() error = %v", err)
	}
	groupService, err := group.NewService(pool, authorization, requestAuthorizer, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &identityHTTPFixture{
		ctx: ctx, adminContext: adminContext, pool: pool, auditDB: auditDB,
		adminPrincipal: adminPrincipal, member: member, authorization: authorization,
		dependencies: httpDependencies{
			Sessions: sessions, Audits: auditService, Groups: groupService, Authorizer: requestAuthorizer,
		},
	}
	send := func(principal authz.Principal, method, path, body string, allowCached bool, version ...string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, method, identityHTTPOrigin+path, strings.NewReader(body))
		if allowCached {
			request.Header.Set("Izena-Allow-Cached", "true")
		}
		if len(version) != 0 {
			request.Header.Set("Izena-Expected-Version", version[0])
		}
		if principal.CredentialID != uuid.Nil {
			request.Header.Set("Authorization", "Bearer "+rand.Text())
		} else {
			proof := adminSessionProof
			csrf := csrfToken
			if principal.ID == memberID {
				proof = memberSessionProof
				csrf = csrfMemberToken
			}
			request.AddCookie(securitySessionCookie(sessions.CookieName(), proof))
			request.Header.Set("Origin", identityHTTPOrigin)
			if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
				request.Header.Set(session.CSRFHeaderName, csrf)
			}
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		recorder := httptest.NewRecorder()
		fixture.httpServer.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	fixture.cachedZone = func(actor authz.Principal, path string) *httptest.ResponseRecorder {
		return send(actor, http.MethodGet, path, "", true)
	}
	fixture.doAs = func(principal authz.Principal, method, path, body string, version ...string) *httptest.ResponseRecorder {
		return send(principal, method, path, body, false, version...)
	}
	fixture.do = func(method, path, body string, version ...string) *httptest.ResponseRecorder {
		return fixture.doAs(adminPrincipal, method, path, body, version...)
	}
	return fixture
}

func (fixture *identityHTTPFixture) checkFailedRenames(t *testing.T, denied httpDependencies, path string, assertRollback func(string)) {
	t.Helper()
	unavailable := fixture.dependencies
	failingAudit, err := audit.NewService(auditFinalizeFailureStore{fixture.pool}, unavailable.Authorizer, fixture.authorization.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	unavailable.Audits = failingAudit
	previousServer := fixture.httpServer
	defer func() { fixture.httpServer = previousServer }()
	for _, test := range []struct {
		deps         httpDependencies
		wantHTTP     int
		wantProblem  string
		wantFailures uint64
	}{
		{denied, http.StatusForbidden, "forbidden", 0},
		{unavailable, http.StatusServiceUnavailable, "dependency_unavailable", 1},
	} {
		fixture.httpServer = newHTTPServer(&config.Config{PublicURL: identityHTTPOrigin}, fixture.ctx, test.deps)
		response := fixture.do(http.MethodPatch, path, `{"name":"Uncommitted rename"}`)
		assertProblem(t, response, test.wantHTTP, test.wantProblem)
		if failures := test.deps.Audits.Writer().FinalizationFailureCount(); failures != test.wantFailures {
			t.Fatalf("finalization failures = %d, want %d", failures, test.wantFailures)
		}
		assertRollback(response.Header().Get(httpserver.RequestIDHeader))
	}
}

func (fixture *identityHTTPFixture) testGlobalAdministratorLifecycle(t *testing.T) {
	t.Helper()
	ctx, authorization := fixture.ctx, fixture.authorization
	adminID, memberID := fixture.adminPrincipal.ID, fixture.member.ID
	do, doAs := fixture.do, fixture.doAs
	memberPrincipal := authz.User(memberID)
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
	if role, err := authorization.ResourceRole(ctx, memberPrincipal, authz.System(), authz.RelationAdmin); err != nil || role != authz.RelationAdmin {
		t.Fatalf("granted administrator role = %q, %v", role, err)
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
	if role, err := authorization.ResourceRole(ctx, memberPrincipal, authz.System(), authz.RelationAdmin); err != nil || role != "" {
		t.Fatalf("revoked administrator role = %q, %v", role, err)
	}
}

func (fixture *identityHTTPFixture) testGroupAdministration(t *testing.T) api.Group {
	t.Helper()
	ctx, pool, auditDB := fixture.ctx, fixture.pool, fixture.auditDB
	adminPrincipal, memberID := fixture.adminPrincipal, fixture.member.ID
	do, doAs := fixture.do, fixture.doAs
	var rejectedRequestID string
	directoryGroup := `{"name":"Operators","directory_source":{"provider":"oidc","group":"ops"}}`
	for _, test := range []struct {
		actor              authz.Principal
		status             int
		problem, auditCode string
	}{
		{adminPrincipal, http.StatusBadRequest, "invalid_group", "invalid_request"},
	} {
		response := doAs(test.actor, http.MethodPost, "/api/v1/groups", directoryGroup)
		assertProblem(t, response, test.status, test.problem)
		var count int
		var failed bool
		requestID := response.Header().Get(httpserver.RequestIDHeader)
		if test.actor == adminPrincipal {
			rejectedRequestID = requestID
		}
		err := auditDB.QueryRowContext(ctx, `select count(*) over (),
			action = $2 and status = 'failed' and error_code = $3 and actor_id = $4 and resource_id is null and completed_at is not null
			from audit_events where request_id = $1`, requestID, audit.ActionGroupCreate, test.auditCode, test.actor.ID).Scan(&count, &failed)
		if err != nil || requestID == "" || count != 1 || !failed {
			t.Fatalf("rejected group creation (%s) = %d rows, failed=%t, error=%v", test.auditCode, count, failed, err)
		}
	}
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
	t.Cleanup(func() { _ = fixture.dependencies.Groups.Delete(fixture.adminContext, adminPrincipal, operators.Id) })
	createdRequestID := createdGroup.Header().Get(httpserver.RequestIDHeader)
	fixture.assertAuditOutcomes(t, "/api/v1/audit-events", audit.ActionGroupCreate, map[string]api.AuditEventStatus{
		createdRequestID:  api.AuditEventStatusSucceeded,
		rejectedRequestID: api.AuditEventStatusFailed,
	})
	var target string
	if err := auditDB.QueryRowContext(ctx, "SELECT resource_id FROM audit_events WHERE request_id = $1", createdRequestID).Scan(&target); err != nil || target != operators.Id.String() {
		t.Fatalf("created group audit target = %q, %v", target, err)
	}
	t.Run("group renames retain only committed audit snapshots", func(t *testing.T) {
		newName := "Renamed operators " + uuid.NewString()
		response := do(http.MethodPatch, operatorsPath, fmt.Sprintf(`{"name":%q}`, " "+newName+" "))
		if response.Code != http.StatusOK {
			t.Fatalf("group rename = %d %s", response.Code, response.Body.String())
		}
		updated := decodeResponse[api.Group](t, response.Body.Bytes())
		before, err := pool.GroupByID(ctx, operators.Id)
		if err != nil || updated.Id != operators.Id || updated.Name != newName || !updated.CreatedAt.Equal(operators.CreatedAt) || before.Name != newName {
			t.Fatalf("group rename = %+v, stored name = %q, error = %v", updated, before.Name, err)
		}
		assertRenameSnapshot(t, auditDB, adminPrincipal.ID, response.Header().Get(httpserver.RequestIDHeader), audit.ActionGroupUpdate, "group_name", newName, audit.StatusSucceeded)
		operators = updated

		denied := fixture.dependencies
		locker := browserMutationLocker{locker: pool, sessions: denied.Sessions}
		denied.Groups, err = group.NewService(deniedRename{pool}, fixture.authorization, denied.Authorizer, locker)
		if err != nil {
			t.Fatal(err)
		}
		fixture.checkFailedRenames(t, denied, operatorsPath, func(requestID string) {
			t.Helper()
			after, err := pool.GroupByID(ctx, operators.Id)
			if err != nil || after.Name != before.Name || !after.UpdatedAt.Equal(before.UpdatedAt) {
				t.Fatalf("failed request committed the group update: %+v, %v", after, err)
			}
			assertRenameSnapshot(t, auditDB, adminPrincipal.ID, requestID, audit.ActionGroupUpdate, "group_name", before.Name, audit.StatusFailed)
		})
	})
	if response := do(http.MethodPut, operatorsPath+"/members", fmt.Sprintf(`{"user_ids":[%q]}`, memberID)); response.Code != http.StatusOK {
		t.Fatalf("set group members status = %d; body = %s", response.Code, response.Body.String())
	}
	return operators
}
