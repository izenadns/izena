package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
)

func (h apiHandler) ListGlobalAdministrators(ctx context.Context, _ api.ListGlobalAdministratorsRequestObject) (api.ListGlobalAdministratorsResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	principals, err := h.access.ListGlobalAdministrators(ctx, actor)
	if err != nil {
		return nil, globalAdminListError(err)
	}
	items := make([]api.GlobalAdministrator, 0, len(principals))
	for _, principal := range principals {
		items = append(items, api.GlobalAdministrator{
			PrincipalKind: api.GlobalAdministratorPrincipalKind(principal.Principal.Kind),
			PrincipalId:   uuid.MustParse(principal.Principal.ID),
			PrincipalName: &principal.Name, PrincipalEmail: optionalPrincipalEmail(principal.Email),
		})
	}

	return api.ListGlobalAdministrators200JSONResponse(items), nil
}

func (h apiHandler) GrantGlobalAdministrator(ctx context.Context, request api.GrantGlobalAdministratorRequestObject) (api.GrantGlobalAdministratorResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	principal, err := principalFromGrant(request.PrincipalKind, request.PrincipalId)
	if err != nil {
		return nil, problemError(400, "invalid_principal", "The principal is invalid")
	}
	if err := h.access.GrantGlobalAdministrator(ctx, actor, principal); err != nil {
		return nil, globalAdminGrantError(err)
	}

	return api.GrantGlobalAdministrator204Response{}, nil
}

func (h apiHandler) RevokeGlobalAdministrator(ctx context.Context, request api.RevokeGlobalAdministratorRequestObject) (api.RevokeGlobalAdministratorResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	principal, err := principalFromGrant(request.PrincipalKind, request.PrincipalId)
	if err != nil {
		return nil, problemError(400, "invalid_principal", "The principal is invalid")
	}
	if err := h.access.RevokeGlobalAdministrator(ctx, actor, principal); err != nil {
		return nil, globalAdminRevokeError(err)
	}

	return api.RevokeGlobalAdministrator204Response{}, nil
}

func globalAdminListError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage global administrators")
	}
	if errors.Is(err, access.ErrDirectory) {
		return problemError(503, "identity_directory_unavailable", "The identity directory is temporarily unavailable")
	}
	return problemError(503, "authorization_service_unavailable", "The authorization service is temporarily unavailable")
}

func globalAdminGrantError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage global administrators")
	}
	if errors.Is(err, authz.ErrInvalidPrincipal) {
		return problemError(400, "invalid_principal", "The principal is invalid")
	}
	if errors.Is(err, access.ErrInvalid) {
		return problemError(400, "invalid_principal", "The principal is invalid")
	}
	if errors.Is(err, access.ErrNotFound) {
		return problemError(404, "principal_not_found", "The principal was not found")
	}
	if errors.Is(err, access.ErrDisabled) {
		return problemError(409, "principal_disabled", "The principal is disabled")
	}
	return preserveSessionError(err, problemError(503, "authorization_service_unavailable", "The authorization service is temporarily unavailable"))
}

func globalAdminRevokeError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage global administrators")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	}
	if errors.Is(err, authz.ErrInvalidPrincipal) {
		return problemError(404, "administrator_not_found", "Global administrator not found")
	}
	return preserveSessionError(err, problemError(503, "authorization_service_unavailable", "The authorization service is temporarily unavailable"))
}
