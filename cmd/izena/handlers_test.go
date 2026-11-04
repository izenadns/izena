package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestIdentityReadAndDeleteErrorMappings(t *testing.T) {
	for _, operation := range []struct {
		name         string
		mapError     func(error) error
		invalid      error
		invalidCode  string
		notFound     error
		notFoundCode string
		unavailable  string
	}{
		{"get group", getGroupError, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "group_service_unavailable"},
		{"delete group", deleteGroupError, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "group_service_unavailable"},
		{"list group members", listGroupMembersError, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "identity_service_unavailable"},
		{"replace group members", replaceGroupMembersError, group.ErrInvalid, "invalid_group_members", group.ErrNotFound, "group_not_found", "identity_service_unavailable"},
		{"get user", getUserError, identity.ErrInvalidUserInput, "invalid_request", identity.ErrUserNotFound, "user_not_found", "user_service_unavailable"},
		{"list service account tokens", globalTokenListError, serviceaccount.ErrInvalidAPIToken, "invalid_request", db.ErrServiceAccountNotFound, "service_account_not_found", "token_service_unavailable"},
	} {
		t.Run(operation.name, func(t *testing.T) {
			for _, failure := range []struct {
				name   string
				err    error
				status int
				code   string
			}{
				{"invalid input", errors.Join(errors.New("private diagnostic"), operation.invalid), 400, operation.invalidCode},
				{"forbidden", authz.ErrForbidden, 403, "forbidden"},
				{"not found", operation.notFound, 404, operation.notFoundCode},
				{"dependency", db.ErrQuery, 503, operation.unavailable},
				{"unknown", errors.New("private diagnostic"), 503, operation.unavailable},
			} {
				t.Run(failure.name, func(t *testing.T) {
					body := handlerProblem(t, operation.mapError(failure.err))
					if body.Status != failure.status || body.Code != failure.code || strings.Contains(body.Detail, "private diagnostic") {
						t.Fatalf("problem = %+v, want HTTP %d/%s without private detail", body, failure.status, failure.code)
					}
				})
			}
		})
	}
	for _, conflict := range []struct {
		err  error
		code string
	}{{authz.ErrLastOwner, "last_owner"}, {authz.ErrLastGlobalAdmin, "last_global_admin"}} {
		body := handlerProblem(t, deleteGroupError(conflict.err))
		if body.Status != 409 || body.Code != conflict.code {
			t.Fatalf("delete group conflict = %+v, want HTTP 409/%s", body, conflict.code)
		}
	}
	t.Run("get user unavailable configuration", func(t *testing.T) {
		body := handlerProblem(t, getUserError(identity.ErrInvalidUser))
		if body.Status != 503 || body.Code != "user_service_unavailable" {
			t.Fatalf("unavailable user service = %+v, want HTTP 503/user_service_unavailable", body)
		}
	})
}

func TestNilIdentityIdentifiersReturnBadRequest(t *testing.T) {
	bearer := securityTestBearer{principal: authz.ServiceAccount(uuid.NewString())}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
		Groups: &group.Service{}, GlobalTokens: &serviceaccount.GlobalTokenService{}, Bearer: bearer,
	})
	for _, operation := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/groups/" + uuid.Nil.String()},
		{http.MethodDelete, "/api/v1/groups/" + uuid.Nil.String()},
		{http.MethodGet, "/api/v1/groups/" + uuid.Nil.String() + "/members"},
		{http.MethodGet, "/api/v1/service-accounts/" + uuid.Nil.String() + "/tokens"},
	} {
		t.Run(operation.method+" "+operation.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), operation.method, operation.path, nil)
			request.Header.Set("Authorization", "Bearer fixture")
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("nil identifier returned HTTP %d: %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestIdentityAndAccessHandlersRequireAuthentication(t *testing.T) {
	handler := apiHandler{}
	cases := []struct {
		name string
		call func() (any, error)
	}{
		{
			name: "list groups",
			call: func() (any, error) {
				return handler.ListGroups(context.Background(), api.ListGroupsRequestObject{})
			},
		},
		{
			name: "create group",
			call: func() (any, error) {
				return handler.CreateGroup(context.Background(), api.CreateGroupRequestObject{})
			},
		},
		{
			name: "get group",
			call: func() (any, error) {
				return handler.GetGroup(context.Background(), api.GetGroupRequestObject{})
			},
		},
		{
			name: "update group",
			call: func() (any, error) {
				return handler.UpdateGroup(context.Background(), api.UpdateGroupRequestObject{})
			},
		},
		{
			name: "delete group",
			call: func() (any, error) {
				return handler.DeleteGroup(context.Background(), api.DeleteGroupRequestObject{})
			},
		},
		{
			name: "list group members",
			call: func() (any, error) {
				return handler.ListGroupMembers(context.Background(), api.ListGroupMembersRequestObject{})
			},
		},
		{
			name: "replace group members",
			call: func() (any, error) {
				return handler.ReplaceGroupMembers(context.Background(), api.ReplaceGroupMembersRequestObject{})
			},
		},
		{
			name: "list global service accounts",
			call: func() (any, error) {
				return handler.ListGlobalServiceAccounts(context.Background(), api.ListGlobalServiceAccountsRequestObject{})
			},
		},
		{
			name: "create global service account",
			call: func() (any, error) {
				return handler.CreateGlobalServiceAccount(context.Background(), api.CreateGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "get global service account",
			call: func() (any, error) {
				return handler.GetGlobalServiceAccount(context.Background(), api.GetGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "update global service account",
			call: func() (any, error) {
				return handler.UpdateGlobalServiceAccount(context.Background(), api.UpdateGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "delete global service account",
			call: func() (any, error) {
				return handler.DeleteGlobalServiceAccount(context.Background(), api.DeleteGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "enable global service account",
			call: func() (any, error) {
				return handler.EnableGlobalServiceAccount(context.Background(), api.EnableGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "disable global service account",
			call: func() (any, error) {
				return handler.DisableGlobalServiceAccount(context.Background(), api.DisableGlobalServiceAccountRequestObject{})
			},
		},
		{
			name: "list global service account tokens",
			call: func() (any, error) {
				return handler.ListGlobalServiceAccountTokens(context.Background(), api.ListGlobalServiceAccountTokensRequestObject{})
			},
		},
		{
			name: "create global service account token",
			call: func() (any, error) {
				return handler.CreateGlobalServiceAccountToken(context.Background(), api.CreateGlobalServiceAccountTokenRequestObject{})
			},
		},
		{
			name: "delete global service account token",
			call: func() (any, error) {
				return handler.DeleteGlobalServiceAccountToken(context.Background(), api.DeleteGlobalServiceAccountTokenRequestObject{})
			},
		},
		{
			name: "disable global service account token",
			call: func() (any, error) {
				return handler.DisableGlobalServiceAccountToken(context.Background(), api.DisableGlobalServiceAccountTokenRequestObject{})
			},
		},
		{
			name: "enable global service account token",
			call: func() (any, error) {
				return handler.EnableGlobalServiceAccountToken(context.Background(), api.EnableGlobalServiceAccountTokenRequestObject{})
			},
		},
		{
			name: "list global administrators",
			call: func() (any, error) {
				return handler.ListGlobalAdministrators(context.Background(), api.ListGlobalAdministratorsRequestObject{})
			},
		},
		{
			name: "list environment grants",
			call: func() (any, error) {
				return handler.ListEnvironmentGrants(context.Background(), api.ListEnvironmentGrantsRequestObject{})
			},
		},
		{
			name: "list grantable identities",
			call: func() (any, error) {
				return handler.ListGrantableIdentities(context.Background(), api.ListGrantableIdentitiesRequestObject{})
			},
		},
		{
			name: "grant global administrator",
			call: func() (any, error) {
				return handler.GrantGlobalAdministrator(context.Background(), api.GrantGlobalAdministratorRequestObject{})
			},
		},
		{
			name: "create environment grant",
			call: func() (any, error) {
				return handler.CreateEnvironmentGrant(context.Background(), api.CreateEnvironmentGrantRequestObject{})
			},
		},
		{
			name: "update environment grant",
			call: func() (any, error) {
				return handler.UpdateEnvironmentGrant(context.Background(), api.UpdateEnvironmentGrantRequestObject{})
			},
		},
		{
			name: "delete environment grant",
			call: func() (any, error) {
				return handler.DeleteEnvironmentGrant(context.Background(), api.DeleteEnvironmentGrantRequestObject{})
			},
		},
		{
			name: "revoke global administrator",
			call: func() (any, error) {
				return handler.RevokeGlobalAdministrator(context.Background(), api.RevokeGlobalAdministratorRequestObject{})
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := testCase.call()
			body := handlerProblem(t, err)
			if body.Status != 401 || body.Code != "authentication_required" {
				t.Fatalf("problem = %+v", body)
			}

		})
	}
}
