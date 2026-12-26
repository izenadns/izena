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

	"github.com/izenadns/izena/internal/census"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/httpserver"
)

func TestEnvironmentAdministrationUsesOpenFGAAndHTTP(t *testing.T) {
	fixture := newEnvironmentHTTPFixture(t)
	ctx, adminContext := fixture.ctx, fixture.adminContext
	pool, auditDB := fixture.pool, fixture.auditDB
	adminPrincipal, memberID := fixture.adminPrincipal, fixture.member.ID
	adminID := adminPrincipal.ID
	authorization := fixture.authorization
	environmentService := fixture.environmentService
	dependencies := fixture.dependencies
	do, doAs, assertAuditEvent := fixture.do, fixture.doAs, fixture.assertAuditEvent

	t.Run("global administrator lifecycle uses the access service", fixture.testGlobalAdministratorLifecycle)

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
	denied := dependencies
	locker := browserMutationLocker{locker: pool, sessions: dependencies.Sessions}
	denied.Environments, err = environment.NewEnvironmentService(deniedRename{pool}, dependencies.Authorizer, authorization, locker)
	if err != nil {
		t.Fatal(err)
	}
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
		view, err := pool.ReadCensus(ctx, parsedEnvironmentID, nil, census.AuditWindowDays)
		if err != nil || len(view.Environments) != 1 || view.Environments[0].Name != updated.Name {
			t.Fatalf("census did not load the committed rename: %v", err)
		}
		before, err = pool.EnvironmentByID(ctx, parsedEnvironmentID)
		if err != nil {
			t.Fatal(err)
		}

		fixture.checkFailedRenames(t, denied, "/api/v1/environments/"+environmentID, func(requestID string) {
			t.Helper()
			after, err := pool.EnvironmentByID(ctx, parsedEnvironmentID)
			if err != nil || after.Name != before.Name || !after.UpdatedAt.Equal(before.UpdatedAt) {
				t.Fatalf("failed request committed the environment update: %+v, %v", after, err)
			}
			assertRenameSnapshot(t, auditDB, adminID, requestID, audit.ActionEnvironmentUpdate, "environment_name", before.Name, audit.StatusFailed)
		})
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
	createdRequestID := createdResponse.Header().Get(httpserver.RequestIDHeader)
	rejectedRequestID := malformedMutation.Header().Get(httpserver.RequestIDHeader)
	fixture.assertAuditOutcomes(t, "/api/v1/environments/"+environmentID+"/audit-events", audit.ActionEnvironmentCreate, map[string]api.AuditEventStatus{
		createdRequestID: api.AuditEventStatusSucceeded,
	})
	fixture.assertAuditOutcomes(t, "/api/v1/audit-events", audit.ActionEnvironmentCreate, map[string]api.AuditEventStatus{
		createdRequestID:  api.AuditEventStatusSucceeded,
		rejectedRequestID: api.AuditEventStatusFailed,
	})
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
	t.Run("a member sees only the granted environment and its activity", func(t *testing.T) {
		base := "/api/v1/environments/" + environmentID
		f, viewer := fixture, authz.User(memberID)
		assertProblem(t, f.doAs(viewer, http.MethodGet, base+"/census", ""), http.StatusForbidden, "forbidden")
		assertProblem(t, f.do(http.MethodGet, "/api/v1/environments/"+uuid.NewString()+"/census", ""), http.StatusNotFound, "environment_not_found")
		body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"all_zones"}`, memberID)
		created := f.do(http.MethodPost, base+"/grants", body)
		apiResponse(t, created, http.StatusCreated)
		f.assertGrantPrincipal(t, created, audit.ActionEnvironmentGrantCreate)
		f.assertMemberEnvironment(t, parsedEnvironmentID)
		history := decodeResponse[api.AuditPage](t, apiResponse(t, f.doAs(viewer, http.MethodGet, base+"/audit-events", ""), http.StatusOK))
		view := decodeResponse[api.EnvironmentCensus](t, apiResponse(t, f.doAs(viewer, http.MethodGet, base+"/census", ""), http.StatusOK))
		var writes int64
		for _, day := range view.AuditActivity {
			writes += day.Total
		}
		if writes == 0 || writes != int64(len(history.Items)) || len(view.AuditByResource) != 2 {
			t.Fatalf("charts disagree with granted history: %d writes, %d events, buckets %v", writes, len(history.Items), view.AuditByResource)
		}
		revoked := f.do(http.MethodDelete, base+"/grants/user/"+memberID.String()+"/admin", "")
		apiResponse(t, revoked, http.StatusNoContent)
		f.assertGrantPrincipal(t, revoked, audit.ActionEnvironmentGrantDelete)
	})
	operators := fixture.testGroupAdministration(t)
	operatorsPath := "/api/v1/groups/" + operators.Id.String()
	groupGrantPath := "/api/v1/environments/" + environmentID + "/grants"
	if response := do(http.MethodPost, groupGrantPath, fmt.Sprintf(`{"principal_kind":"group","principal_id":%q,"role":"viewer","scope":"all_zones"}`, operators.Id)); response.Code != http.StatusCreated {
		t.Fatalf("grant group access status = %d; body = %s", response.Code, response.Body.String())
	}

	testGroupConflicts(t, func(method, path, body string, status int) string {
		t.Helper()
		return string(apiResponse(t, do(method, path, body), status))
	}, operators, memberID)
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
		if grant.PrincipalKind == api.EnvironmentGrantPrincipalKindGroup && grant.PrincipalId == operators.Id && grant.Role == api.EnvironmentRoleViewer && grant.PrincipalName != nil && *grant.PrincipalName == operators.Name {
			groupGrantRetained = true
		}
	}
	if !groupGrantRetained {
		t.Fatalf("group grant lost after conflict: %+v", groupGrants)
	}
	response := doAs(authz.User(memberID), http.MethodGet, "/api/v1/environments/"+environmentID, "")
	visible := decodeResponse[api.Environment](t, apiResponse(t, response, http.StatusOK))
	if visible.Role == nil || *visible.Role != api.EnvironmentRoleViewer {
		t.Fatal("group member lost viewer access after conflict")
	}
	if response := do(http.MethodDelete, operatorsPath, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete group status = %d; body = %s", response.Code, response.Body.String())
	}
	if response := do(http.MethodDelete, "/api/v1/environments/"+environmentID, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete environment status = %d; body = %s", response.Code, response.Body.String())
	}
}

func (p deniedRename) UpdateEnvironment(ctx context.Context, record db.EnvironmentRecord) (db.EnvironmentRecord, error) {
	if _, err := p.Pool.UpdateEnvironment(ctx, record); err != nil {
		return db.EnvironmentRecord{}, err
	}
	return db.EnvironmentRecord{}, authz.ErrForbidden
}
