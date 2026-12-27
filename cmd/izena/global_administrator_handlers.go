package main

import (
	"context"
	"errors"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
)

func (h apiHandler) ListGlobalAdministrators(ctx context.Context, _ api.ListGlobalAdministratorsRequestObject) (api.ListGlobalAdministratorsResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	principals, err := h.access.ListGlobalAdministrators(ctx, actor)
	if err != nil {
		return nil, globalAdminError(err, "list")
	}
	items := make([]api.GlobalAdministrator, 0, len(principals))
	for _, principal := range principals {
		items = append(items, api.GlobalAdministrator{
			PrincipalKind: api.GlobalAdministratorPrincipalKind(principal.Kind),
			PrincipalId:   principal.ID,
			PrincipalName: optionalStringPointer(principal.Name), PrincipalEmail: optionalStringPointer(openapi_types.Email(principal.Email)),
		})
	}

	return api.ListGlobalAdministrators200JSONResponse(items), nil
}

func (h apiHandler) GrantGlobalAdministrator(ctx context.Context, request api.GrantGlobalAdministratorRequestObject) (api.GrantGlobalAdministratorResponseObject, error) {
	if err := h.setGlobalAdministrator(ctx, request.PrincipalKind, request.PrincipalId, "grant"); err != nil {
		return nil, err
	}
	return api.GrantGlobalAdministrator204Response{}, nil
}

func (h apiHandler) RevokeGlobalAdministrator(ctx context.Context, request api.RevokeGlobalAdministratorRequestObject) (api.RevokeGlobalAdministratorResponseObject, error) {
	if err := h.setGlobalAdministrator(ctx, request.PrincipalKind, request.PrincipalId, "revoke"); err != nil {
		return nil, err
	}
	return api.RevokeGlobalAdministrator204Response{}, nil
}

func (h apiHandler) setGlobalAdministrator(ctx context.Context, kind api.PrincipalKind, id api.PrincipalId, operation string) error {
	actor, _ := requestPrincipal(ctx)
	principal, err := principalFromGrant(kind, id)
	if err != nil {
		return problemError(400, "invalid_principal", "The principal is invalid")
	}
	if err := h.access.SetGlobalAdministrator(ctx, actor, principal, operation == "grant"); err != nil {
		return globalAdminError(err, operation)
	}
	return nil
}

func globalAdminError(err error, operation string) error {
	switch {
	case errors.Is(err, authz.ErrWriteUnconfirmed):
		return err
	case isForbidden(err):
		return problemError(403, "forbidden", "You are not allowed to manage global administrators")
	case operation == "list" && errors.Is(err, access.ErrDirectory):
		return problemError(503, "identity_directory_unavailable", "The identity directory is temporarily unavailable")
	case operation == "grant" && (errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, access.ErrInvalid)):
		return problemError(400, "invalid_principal", "The principal is invalid")
	case operation == "grant" && errors.Is(err, access.ErrNotFound):
		return problemError(404, "principal_not_found", "The principal was not found")
	case operation == "grant" && errors.Is(err, access.ErrDisabled):
		return problemError(409, "principal_disabled", "The principal is disabled")
	case operation == "revoke" && errors.Is(err, authz.ErrLastGlobalAdmin):
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	case operation == "revoke" && errors.Is(err, authz.ErrInvalidPrincipal):
		return problemError(404, "administrator_not_found", "Global administrator not found")
	}
	fallback := problemError(503, "authorization_service_unavailable", "The authorization service is temporarily unavailable")
	if operation == "list" {
		return fallback
	}
	return preserveSessionError(err, fallback)
}
