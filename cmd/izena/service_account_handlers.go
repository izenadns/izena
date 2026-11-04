package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/serviceaccount"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListGlobalServiceAccounts(ctx context.Context, request api.ListGlobalServiceAccountsRequestObject) (api.ListGlobalServiceAccountsResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	search, limit, offset := "", 0, 0
	if request.Params.Search != nil {
		search = *request.Params.Search
	}
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.globalAccounts.List(ctx, actor, search, limit, offset)
	if err != nil {
		return nil, listGlobalServiceAccountsError(err)
	}
	items := make([]api.GlobalServiceAccount, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, globalServiceAccountResponse(item))
	}
	return api.ListGlobalServiceAccounts200JSONResponse(api.GlobalServiceAccountPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateGlobalServiceAccount(ctx context.Context, request api.CreateGlobalServiceAccountRequestObject) (api.CreateGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	description := ""
	if request.Body.Description != nil {
		description = *request.Body.Description
	}
	value, err := h.globalAccounts.Create(ctx, actor, request.Body.Name, description)
	if err != nil {
		return nil, createGlobalServiceAccountError(err)
	}
	return api.CreateGlobalServiceAccount201JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) GetGlobalServiceAccount(ctx context.Context, request api.GetGlobalServiceAccountRequestObject) (api.GetGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.globalAccounts.Get(ctx, actor, uuid.UUID(request.ServiceAccountId))
	if err != nil {
		return nil, getGlobalServiceAccountError(err)
	}
	return api.GetGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) UpdateGlobalServiceAccount(ctx context.Context, request api.UpdateGlobalServiceAccountRequestObject) (api.UpdateGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	value, err := h.globalAccounts.Update(ctx, actor, uuid.UUID(request.ServiceAccountId), request.Body.Name, request.Body.Description)
	if err != nil {
		return nil, updateGlobalServiceAccountError(err)
	}
	return api.UpdateGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) DeleteGlobalServiceAccount(ctx context.Context, request api.DeleteGlobalServiceAccountRequestObject) (api.DeleteGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.globalAccounts.Delete(ctx, actor, uuid.UUID(request.ServiceAccountId)); err != nil {
		return nil, deleteGlobalServiceAccountError(err)
	}
	return api.DeleteGlobalServiceAccount204Response{}, nil
}

func (h apiHandler) EnableGlobalServiceAccount(ctx context.Context, request api.EnableGlobalServiceAccountRequestObject) (api.EnableGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.globalAccounts.SetStatus(ctx, actor, uuid.UUID(request.ServiceAccountId), true)
	if err != nil {
		return nil, enableGlobalServiceAccountStatusError(err)
	}
	return api.EnableGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) DisableGlobalServiceAccount(ctx context.Context, request api.DisableGlobalServiceAccountRequestObject) (api.DisableGlobalServiceAccountResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.globalAccounts.SetStatus(ctx, actor, uuid.UUID(request.ServiceAccountId), false)
	if err != nil {
		return nil, disableGlobalServiceAccountStatusError(err)
	}
	return api.DisableGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func globalServiceAccountResponse(value serviceaccount.ServiceAccount) api.GlobalServiceAccount {
	return api.GlobalServiceAccount{Id: openapi_types.UUID(value.ID), Name: value.Name, Description: value.Description, Status: api.GlobalServiceAccountStatus(value.Status), CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt, DisabledAt: value.DisabledAt}
}

func listGlobalServiceAccountsError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account_query", "The service-account query is invalid")
	}
	return problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable")
}

func createGlobalServiceAccountError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	if errors.Is(err, db.ErrServiceAccountConflict) {
		return problemError(409, "service_account_exists", "A service account with that name already exists")
	}
	return preserveSessionError(err, problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable"))
}

func getGlobalServiceAccountError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	return problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable")
}

func updateGlobalServiceAccountError(err error) error {
	if errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
		return problemError(409, "service_account_deleting", "This service account is being deleted")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	if errors.Is(err, db.ErrServiceAccountConflict) {
		return problemError(409, "service_account_exists", "A service account with that name already exists")
	}
	return preserveSessionError(err, problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable"))
}

func deleteGlobalServiceAccountError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The last environment owner cannot be removed")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	}
	return preserveSessionError(err, problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable"))
}

func enableGlobalServiceAccountStatusError(err error) error {
	if errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
		return problemError(409, "service_account_deleting", "This service account is being deleted")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	return preserveSessionError(err, problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable"))
}

func disableGlobalServiceAccountStatusError(err error) error {
	if errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
		return problemError(409, "service_account_deleting", "This service account is being deleted")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount) {
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The last environment owner cannot be removed")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	}
	return preserveSessionError(err, problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable"))
}
