package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/environment"
)

// Recheck the browser binding without extending the session. The service
// revalidates bearer credentials together with the environment grants.
func (h apiHandler) checkEnvironmentReader(ctx context.Context, principal authz.Principal) error {
	if principal.CredentialID != uuid.Nil {
		return nil
	}
	return h.sessions.CheckBrowser(ctx, principal.ID)
}

func (h apiHandler) ListEnvironments(ctx context.Context, request api.ListEnvironmentsRequestObject) (api.ListEnvironmentsResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	search := ""
	if request.Params.Search != nil {
		search = *request.Params.Search
	}
	limit, offset := 100, 0
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.environments.List(ctx, principal, search, limit, offset)
	if err != nil {
		return nil, listEnvironmentsError(err)
	}
	if err := h.checkEnvironmentReader(ctx, principal); err != nil {
		return nil, err
	}
	items := make([]api.Environment, 0, len(page.Items))
	for _, value := range page.Items {
		items = append(items, environmentResponse(value))
	}
	return api.ListEnvironments200JSONResponse(api.EnvironmentPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // environment service enforces API pagination bounds
}

func (h apiHandler) CreateEnvironment(ctx context.Context, request api.CreateEnvironmentRequestObject) (api.CreateEnvironmentResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_environment", "The environment request is invalid")
	}
	value, err := h.environments.Create(ctx, principal, request.Body.Name)
	if err != nil {
		return nil, createEnvironmentError(err)
	}
	return api.CreateEnvironment201JSONResponse(environmentResponse(value)), nil
}

func (h apiHandler) GetEnvironment(ctx context.Context, request api.GetEnvironmentRequestObject) (api.GetEnvironmentResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	value, err := h.environments.Get(ctx, principal, uuid.UUID(request.EnvironmentId))
	if err != nil {
		return nil, getEnvironmentError(err)
	}
	if err := h.checkEnvironmentReader(ctx, principal); err != nil {
		return nil, err
	}
	return api.GetEnvironment200JSONResponse(environmentResponse(value)), nil
}

func (h apiHandler) UpdateEnvironment(ctx context.Context, request api.UpdateEnvironmentRequestObject) (api.UpdateEnvironmentResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_environment", "The environment request is invalid")
	}
	value, err := h.environments.Update(ctx, principal, uuid.UUID(request.EnvironmentId), request.Body.Name)
	if err != nil {
		return nil, updateEnvironmentError(err)
	}
	return api.UpdateEnvironment200JSONResponse(environmentResponse(value)), nil
}

func (h apiHandler) DeleteEnvironment(ctx context.Context, request api.DeleteEnvironmentRequestObject) (api.DeleteEnvironmentResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if err := h.environments.Delete(ctx, principal, uuid.UUID(request.EnvironmentId)); err != nil {
		return nil, deleteEnvironmentError(err)
	}
	return api.DeleteEnvironment204Response{}, nil
}

func environmentResponse(value environment.Environment) api.Environment {
	response := api.Environment{Id: openapi_types.UUID(value.ID), Name: value.Name, CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt}
	if value.Role != "" {
		role := api.EnvironmentRole(value.Role)
		response.Role = &role
	}
	return response
}

func listEnvironmentsError(err error) error {
	switch {
	case errors.Is(err, environment.ErrEnvironmentInput):
		return problemError(400, "invalid_environment_query", "The environment query is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view environments")
	default:
		return problemError(503, "environment_service_unavailable", "Environment service is temporarily unavailable")
	}
}

func createEnvironmentError(err error) error {
	switch {
	case errors.Is(err, environment.ErrEnvironmentInput):
		return problemError(400, "invalid_environment", "The environment request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to create environments")

	default:
		return preserveSessionError(err, problemError(503, "environment_service_unavailable", "Environment service is temporarily unavailable"))
	}
}

func getEnvironmentError(err error) error {
	switch {
	case errors.Is(err, environment.ErrEnvironmentNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, environment.ErrEnvironmentInput):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view environments")
	default:
		return problemError(503, "environment_service_unavailable", "Environment service is temporarily unavailable")
	}
}

func updateEnvironmentError(err error) error {
	switch {
	case errors.Is(err, environment.ErrEnvironmentInput):
		return problemError(400, "invalid_environment", "The environment request is invalid")
	case errors.Is(err, environment.ErrEnvironmentNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage this environment")

	default:
		return preserveSessionError(err, problemError(503, "environment_service_unavailable", "Environment service is temporarily unavailable"))
	}
}

func deleteEnvironmentError(err error) error {
	switch {
	case errors.Is(err, authz.ErrWriteUnconfirmed):
		return err
	case errors.Is(err, environment.ErrEnvironmentInput):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, environment.ErrEnvironmentNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, environment.ErrEnvironmentDependencies):
		return problemError(409, "environment_dependencies", "Remove dependent resources before deleting the environment")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "Only an environment owner may delete the environment")

	default:
		return preserveSessionError(err, problemError(503, "environment_service_unavailable", "Environment service is temporarily unavailable"))
	}
}
