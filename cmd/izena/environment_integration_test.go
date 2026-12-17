//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
)

func TestEnvironmentAdministrationUsesOpenFGAAndHTTP(t *testing.T) {
	provider := &individualRecordFixture{records: make(map[string]connector.IndividualRecord)}
	fixture := newEnvironmentHTTPFixture(t, provider)
	ctx, adminContext := fixture.ctx, fixture.adminContext
	pool, auditDB := fixture.pool, fixture.auditDB
	adminPrincipal, memberID := fixture.adminPrincipal, fixture.member.ID
	adminID := adminPrincipal.ID
	authorization := fixture.authorization
	environmentService, groupService := fixture.environmentService, fixture.groupService
	dependencies := fixture.dependencies
	do, doAs, assertAuditEvent := fixture.do, fixture.doAs, fixture.assertAuditEvent

	t.Run("global administrator lifecycle uses the access service", func(t *testing.T) {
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
		_, count, err := pool.ListEnvironments(ctx, "", nil, nil, 1, 0)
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
					_, err = environmentService.Create(adminContext, adminPrincipal, input.text)
				case "rename":
					_, err = environmentService.Update(adminContext, adminPrincipal, parsedEnvironmentID, input.text)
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
		if _, afterCount, err := pool.ListEnvironments(ctx, "", nil, nil, 1, 0); err != nil || afterCount != count {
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

		failingAudit, err := audit.NewService(auditFinalizeFailureStore{pool}, dependencies.Authorizer, authorization.ListEnvironmentPaths)
		if err != nil {
			t.Fatal(err)
		}
		failingDependencies := dependencies
		failingDependencies.Audits = failingAudit
		previousServer := fixture.httpServer
		fixture.httpServer = newHTTPServer(&config.Config{PublicURL: "http://izena.test"}, ctx, failingDependencies)
		defer func() { fixture.httpServer = previousServer }()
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
	missingEnvironment := uuid.New()
	missingAccessPath := "/api/v1/environments/" + missingEnvironment.String()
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
	if grants, err := authorization.ReadEnvironmentGrants(ctx, missingEnvironment, authz.Principal{}); err != nil || len(grants) != 0 {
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
	unauthorizedEnvironmentAudit := doAs(authz.User(memberID), http.MethodGet, "/api/v1/environments/"+environmentID+"/audit-events", "")
	if unauthorizedEnvironmentAudit.Code != http.StatusForbidden || strings.Contains(unauthorizedEnvironmentAudit.Body.String(), `"action":"environment.create"`) {
		t.Fatalf("unauthorized environment audit status = %d; body = %s, want 403 without event disclosure", unauthorizedEnvironmentAudit.Code, unauthorizedEnvironmentAudit.Body.String())
	}
	t.Cleanup(func() {
		for _, principal := range []authz.Principal{adminPrincipal, authz.User(memberID)} {
			for _, relation := range []authz.Relation{authz.RelationOwner, authz.RelationAdmin, authz.RelationOperator, authz.RelationViewer} {
				_ = authorization.ChangeEnvironmentGrant(ctx, principal, relation, "", parsedEnvironmentID, nil, nil)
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
	t.Cleanup(func() { _ = groupService.Delete(adminContext, adminPrincipal, uuid.UUID(operators.Id)) })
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
	t.Cleanup(func() { _ = groupService.Delete(adminContext, adminPrincipal, uuid.UUID(auditors.Id)) })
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
	t.Run("individual records use the public API and real authorization", func(t *testing.T) {
		testIndividualRecordHTTP(t, do, doAs, authz.User(memberID), assertAuditEvent)
	})
	if response := do(http.MethodDelete, "/api/v1/environments/"+environmentID, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete environment status = %d; body = %s", response.Code, response.Body.String())
	}
}

type auditFinalizeFailureStore struct{ *db.Pool }

func (auditFinalizeFailureStore) FinalizeAuditEvent(context.Context, uuid.UUID, db.AuditEventFinalization) (db.AuditEventRecord, error) {
	return db.AuditEventRecord{}, audit.ErrAuditFinalization
}
