package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListUsers(ctx context.Context, request api.ListUsersRequestObject) (api.ListUsersResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	search := ""
	if request.Params.Search != nil {
		search = *request.Params.Search
	}
	status := ""
	if request.Params.Status != nil {
		status = string(*request.Params.Status)
	}
	limit, offset := 0, 0
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.users.List(ctx, principal, search, status, limit, offset)
	if err != nil {
		return nil, listUsersError(err)
	}
	items := make([]api.User, 0, len(page.Items))
	for _, user := range page.Items {
		items = append(items, h.userResponse(user))
	}
	return api.ListUsers200JSONResponse(api.UserPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // user service enforces API pagination bounds
}

func (h apiHandler) CreateUser(ctx context.Context, request api.CreateUserRequestObject) (api.CreateUserResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_user", "The user request is invalid")
	}
	var password []byte
	if request.Body.Password != nil {
		password = []byte(*request.Body.Password)
	}
	user, err := h.users.CreateWithProvider(ctx, principal, string(request.Body.Email), request.Body.DisplayName, string(request.Body.IdentityProvider), password)
	if err != nil {
		return nil, createUserError(err)
	}
	return api.CreateUser201JSONResponse(h.userResponse(user)), nil
}

func (h apiHandler) GetUser(ctx context.Context, request api.GetUserRequestObject) (api.GetUserResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	user, err := h.users.Get(ctx, principal, uuid.UUID(request.UserId))
	if err != nil {
		return nil, getUserError(err)
	}
	return api.GetUser200JSONResponse(h.userResponse(user)), nil
}

func (h apiHandler) UpdateUser(ctx context.Context, request api.UpdateUserRequestObject) (api.UpdateUserResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_user", "The user request is invalid")
	}
	user, err := h.users.UpdateDisplayName(ctx, principal, uuid.UUID(request.UserId), request.Body.DisplayName)
	if err != nil {
		return nil, updateUserError(err)
	}
	return api.UpdateUser200JSONResponse(h.userResponse(user)), nil
}

func (h apiHandler) ResetUserPassword(ctx context.Context, request api.ResetUserPasswordRequestObject) (api.ResetUserPasswordResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil || request.Body.Password == nil || *request.Body.Password == "" {
		return nil, problemError(400, "invalid_password", "The password is invalid")
	}
	if err := h.users.ResetPassword(ctx, principal, uuid.UUID(request.UserId), []byte(*request.Body.Password)); err != nil {
		return nil, resetUserPasswordError(err)
	}
	return api.ResetUserPassword204Response{}, nil
}

func (h apiHandler) DisableUser(ctx context.Context, request api.DisableUserRequestObject) (api.DisableUserResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	user, err := h.users.Disable(ctx, principal, uuid.UUID(request.UserId))
	if err != nil {
		return nil, disableUserError(err)
	}
	return api.DisableUser200JSONResponse(h.userResponse(user)), nil
}

func (h apiHandler) DeleteUser(ctx context.Context, request api.DeleteUserRequestObject) (api.DeleteUserResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	if err := h.users.Delete(ctx, actor, uuid.UUID(request.UserId)); err != nil {
		switch {
		case errors.Is(err, authz.ErrLastOwner):
			return nil, problemError(409, "last_owner", "The last environment owner cannot be deleted")
		case errors.Is(err, authz.ErrLastGlobalAdmin):
			return nil, problemError(409, "last_global_admin", "The last global administrator cannot be deleted")
		case errors.Is(err, identity.ErrInvalidUserInput), errors.Is(err, identity.ErrUserNotFound), errors.Is(err, authz.ErrForbidden):
			return nil, err
		default:
			return nil, preserveSessionError(err, httpserver.ErrOperationUnavailable)
		}
	}
	return api.DeleteUser204Response{}, nil
}

func (h apiHandler) EnableUser(ctx context.Context, request api.EnableUserRequestObject) (api.EnableUserResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	user, err := h.users.Enable(ctx, principal, uuid.UUID(request.UserId))
	if err != nil {
		return nil, enableUserError(err)
	}
	return api.EnableUser200JSONResponse(h.userResponse(user)), nil
}

func (h apiHandler) userResponse(user db.UserRecord) api.User {
	provider := api.IdentityProviderKind(user.IdentityProviderKind)
	return api.User{
		Id: openapi_types.UUID(user.ID), Email: openapi_types.Email(user.Email), DisplayName: user.DisplayName,
		Status: api.UserStatus(user.Status), MustChangePassword: user.MustChangePassword,
		CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt, DisabledAt: user.DisabledAt,
		IdentityProvider: provider,
	}
}

func listUsersError(err error) error {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")
	case errors.Is(err, authz.ErrAuthorizationUnavailable), errors.Is(err, db.ErrQuery), errors.Is(err, identity.ErrUserProvisioning), errors.Is(err, identity.ErrInvalidUser):
		return problemError(503, "user_service_unavailable", "User service is temporarily unavailable")
	default:
		return problemError(400, "invalid_user_query", "The user query is invalid")
	}
}

func createUserError(err error) error {
	switch {
	case errors.Is(err, identity.ErrInvalidUserInput), errors.Is(err, identity.ErrProviderUnavailable), errors.Is(err, identity.ErrInvalidPassword):
		return problemError(400, "invalid_user", "The user request is invalid")
	case errors.Is(err, identity.ErrUserExists):
		return problemError(409, "user_exists", "A user with that email already exists")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return preserveSessionError(err, problemError(503, "user_service_unavailable", "User service is temporarily unavailable"))
	}
}

func getUserError(err error) error {
	switch {
	case errors.Is(err, identity.ErrUserNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "user_not_found", "User not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return operationFallbackError(err, "user_service_unavailable", "User service is temporarily unavailable")
	}
}

func updateUserError(err error) error {
	switch {
	case errors.Is(err, identity.ErrUserDeleting):
		return problemError(409, "user_deleting", "This user is being deleted")
	case errors.Is(err, identity.ErrProviderManaged):
		return problemError(409, "provider_managed", "Manage this user through its identity provider")
	case errors.Is(err, identity.ErrInvalidUserInput):
		return problemError(400, "invalid_user", "The user request is invalid")
	case errors.Is(err, identity.ErrUserNotFound):
		return problemError(404, "user_not_found", "User not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return preserveSessionError(err, problemError(503, "user_service_unavailable", "User service is temporarily unavailable"))
	}
}

func resetUserPasswordError(err error) error {
	switch {
	case errors.Is(err, identity.ErrUserDeleting):
		return problemError(409, "user_deleting", "This user is being deleted")
	case errors.Is(err, identity.ErrProviderManaged):
		return problemError(409, "provider_managed", "Manage this user's password through its identity provider")
	case errors.Is(err, identity.ErrInvalidUserInput), errors.Is(err, identity.ErrInvalidPassword):
		return problemError(400, "invalid_password", "The password is invalid")
	case errors.Is(err, identity.ErrUserNotFound):
		return problemError(404, "user_not_found", "User not found")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return preserveSessionError(err, problemError(503, "user_service_unavailable", "User service is temporarily unavailable"))
	}
}

func disableUserError(err error) error {
	switch {
	case errors.Is(err, identity.ErrUserDeleting):
		return problemError(409, "user_deleting", "This user is being deleted")
	case errors.Is(err, identity.ErrInvalidUserInput):
		return problemError(400, "invalid_user", "The user identifier is invalid")
	case errors.Is(err, identity.ErrUserNotFound), errors.Is(err, db.ErrUserNotFound):
		return problemError(404, "user_not_found", "User not found")
	case errors.Is(err, authz.ErrLastOwner):
		return problemError(409, "last_owner", "The last environment owner cannot be disabled")
	case errors.Is(err, authz.ErrLastGlobalAdmin):
		return problemError(409, "last_global_admin", "The last global administrator cannot be disabled")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return preserveSessionError(err, problemError(503, "user_service_unavailable", "User service is temporarily unavailable"))
	}
}

func enableUserError(err error) error {
	switch {
	case errors.Is(err, identity.ErrInvalidUserInput):
		return problemError(400, "invalid_user", "The user identifier is invalid")
	case errors.Is(err, identity.ErrUserNotFound):
		return problemError(404, "user_not_found", "User not found")
	case errors.Is(err, identity.ErrUserDeleting):
		return problemError(409, "user_deleting", "This user is being deleted")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage users")

	default:
		return preserveSessionError(err, problemError(503, "user_service_unavailable", "User service is temporarily unavailable"))
	}
}
