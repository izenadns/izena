package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListServers(ctx context.Context, request api.ListServersRequestObject) (api.ListServersResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	limit, offset := 0, 0
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.servers.List(ctx, principal, uuid.UUID(request.EnvironmentId), limit, offset)
	if err != nil {
		return nil, listServersError(err)
	}
	items := make([]api.Server, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, serverResponse(item))
	}
	return api.ListServers200JSONResponse(api.ServerPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // server service enforces API pagination bounds
}

func (h apiHandler) CreateServer(ctx context.Context, request api.CreateServerRequestObject) (api.CreateServerResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil || request.Body.ApiKey == nil {
		return nil, problemError(400, "invalid_server", "The server request is invalid")
	}
	value, err := h.servers.Create(ctx, principal, uuid.UUID(request.EnvironmentId), server.CreateInput{
		Name: request.Body.Name, BaseURL: request.Body.BaseUrl, ServerID: request.Body.ServerId,
		APIKey: *request.Body.ApiKey, CABundlePEM: optionalServerString(request.Body.CaBundlePem),
	})
	if err != nil {
		return nil, createServerError(err)
	}
	return api.CreateServer201JSONResponse(serverResponse(value)), nil
}

func (h apiHandler) GetServer(ctx context.Context, request api.GetServerRequestObject) (api.GetServerResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.servers.Get(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId))
	if err != nil {
		return nil, getServerError(err)
	}
	return api.GetServer200JSONResponse(serverResponse(value)), nil
}

func (h apiHandler) UpdateServer(ctx context.Context, request api.UpdateServerRequestObject) (api.UpdateServerResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_server", "The server request is invalid")
	}
	value, err := h.servers.Update(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), server.UpdateInput{
		Name:   request.Body.Name,
		APIKey: request.Body.ApiKey, CABundlePEM: request.Body.CaBundlePem,
	})
	if err != nil {
		return nil, updateServerError(err)
	}
	return api.UpdateServer200JSONResponse(serverResponse(value)), nil
}

func (h apiHandler) TestServer(ctx context.Context, request api.TestServerRequestObject) (api.TestServerResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.servers.Test(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId))
	if err != nil {
		return nil, testServerError(err)
	}
	return api.TestServer200JSONResponse(api.ServerTestResult{
		Status: api.ServerTestResultStatus(value.Status), Code: value.Code, Detail: value.Detail,
		DaemonType: value.DaemonType, Version: value.Version,
	}), nil
}

func (h apiHandler) DeleteServer(ctx context.Context, request api.DeleteServerRequestObject) (api.DeleteServerResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.servers.Delete(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId)); err != nil {
		return nil, deleteServerError(err)
	}
	return api.DeleteServer204Response{}, nil
}

func optionalServerString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func serverResponse(value server.Server) api.Server {
	caConfigured := value.CABundleConfigured
	result := api.Server{
		Id: openapi_types.UUID(value.ID), EnvironmentId: openapi_types.UUID(value.EnvironmentID), Name: value.Name,
		BaseUrl: value.BaseURL, ServerId: value.ServerID, ApiKeyConfigured: value.APIKeyConfigured,
		CaBundleConfigured: &caConfigured, DiscoveredDaemonType: value.DiscoveredDaemonType, DiscoveredVersion: value.DiscoveredVersion,
		LastTestStatus: serverTestStatus(value.LastTestStatus), LastTestCode: value.LastTestCode, LastTestedAt: value.LastTestedAt,
		CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt,
	}
	if value.Role != "" {
		role := api.ServerRole(value.Role)
		result.Role = &role
	}
	return result
}

func serverTestStatus(value *string) *api.ServerLastTestStatus {
	if value == nil {
		return nil
	}
	result := api.ServerLastTestStatus(*value)
	return &result
}

func listServersError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view these servers")
	case errors.Is(err, db.ErrEnvironmentNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	default:
		return problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
}

func createServerError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")

	case errors.Is(err, server.ErrServerConflict):
		return problemError(409, "server_exists", "A server with that name already exists")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage servers")
	case errors.Is(err, authz.ErrNotFound), errors.Is(err, db.ErrEnvironmentNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	default:
		return problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
}

func getServerError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")
	case errors.Is(err, server.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view this server")
	default:
		return problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
}

func updateServerError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")
	case errors.Is(err, server.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, server.ErrServerConflict):
		return problemError(409, "server_exists", "A server with that name already exists")
	case errors.Is(err, server.ErrServerChanged):
		return problemError(409, "server_changed", "The server changed while this update was in progress")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage this server")

	default:
		return problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
}

func testServerError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")
	case errors.Is(err, server.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to test this server")
	default:
		return problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
}

func deleteServerError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerInput):
		return problemError(400, "invalid_server", "The server request is invalid")
	case errors.Is(err, server.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to detach this server")

	default:
		return preserveSessionError(err, problemError(503, "server_service_unavailable", "Server service is temporarily unavailable"))
	}
}
