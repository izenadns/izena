package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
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
		{"get group", func(err error) error { return groupError(err, "get") }, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "group_service_unavailable"},
		{"delete group", func(err error) error { return groupError(err, "delete") }, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "group_service_unavailable"},
		{"list group members", func(err error) error { return groupError(err, "list_members") }, group.ErrInvalid, "invalid_request", group.ErrNotFound, "group_not_found", "identity_service_unavailable"},
		{"replace group members", func(err error) error { return groupError(err, "replace_members") }, group.ErrInvalid, "invalid_group_members", group.ErrNotFound, "group_not_found", "identity_service_unavailable"},
		{"get user", getUserError, identity.ErrInvalidUserInput, "invalid_request", identity.ErrUserNotFound, "user_not_found", "user_service_unavailable"},
		{"list service account tokens", func(err error) error { return globalTokenError(err, "list") }, serviceaccount.ErrInvalidAPIToken, "invalid_request", db.ErrServiceAccountNotFound, "service_account_not_found", "token_service_unavailable"},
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
		body := handlerProblem(t, groupError(conflict.err, "delete"))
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
	bearer := securityTestBearer{principal: authz.ServiceAccount(uuid.New())}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
		Groups: &group.Service{}, GlobalAccounts: &serviceaccount.GlobalService{}, Bearer: bearer,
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

func TestProtectedAPIRequiresAuthentication(t *testing.T) {
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	id := uuid.NewString()
	environment := "/environments/" + id
	for _, operation := range []struct{ method, path string }{
		{http.MethodGet, "/environments"},
		{http.MethodGet, environment + "/grants"},
		{http.MethodGet, environment + "/servers/" + id + "/zones"},
		{http.MethodGet, "/users"},
		{http.MethodGet, "/users/me/tokens"},
		{http.MethodGet, "/groups/" + id + "/members"},
		{http.MethodDelete, "/groups/" + id},
		{http.MethodGet, "/service-accounts"},
		{http.MethodDelete, "/service-accounts/" + id + "/tokens/" + id},
		{http.MethodGet, "/system/administrators"},
		{http.MethodGet, "/audit-events"},
		{http.MethodGet, environment + "/audit-filter-choices?dimension=actor"},
	} {
		t.Run(operation.method+" "+operation.path, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), operation.method, "/api/v1"+operation.path, nil)
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			assertProblem(t, response, http.StatusUnauthorized, "authentication_required")
		})
	}
}
