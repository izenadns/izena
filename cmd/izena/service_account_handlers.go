package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func (h apiHandler) ListGlobalServiceAccounts(ctx context.Context, request api.ListGlobalServiceAccountsRequestObject) (api.ListGlobalServiceAccountsResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	params := request.Params
	page, err := h.globalAccounts.List(ctx, actor, stringValue(params.Search), intValue(params.Limit), intValue(params.Offset))
	if err != nil {
		return nil, globalServiceAccountError(err, "list")
	}
	items := make([]api.GlobalServiceAccount, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, globalServiceAccountResponse(item))
	}
	return api.ListGlobalServiceAccounts200JSONResponse(api.GlobalServiceAccountPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateGlobalServiceAccount(ctx context.Context, request api.CreateGlobalServiceAccountRequestObject) (api.CreateGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	description := stringValue(request.Body.Description)
	value, err := h.globalAccounts.Create(ctx, actor, request.Body.Name, description)
	if err != nil {
		return nil, globalServiceAccountError(err, "create")
	}
	return api.CreateGlobalServiceAccount201JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) GetGlobalServiceAccount(ctx context.Context, request api.GetGlobalServiceAccountRequestObject) (api.GetGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	value, err := h.globalAccounts.Get(ctx, actor, uuid.UUID(request.ServiceAccountId))
	if err != nil {
		return nil, globalServiceAccountError(err, "get")
	}
	return api.GetGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) UpdateGlobalServiceAccount(ctx context.Context, request api.UpdateGlobalServiceAccountRequestObject) (api.UpdateGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_service_account", "The service-account request is invalid")
	}
	value, err := h.globalAccounts.Update(ctx, actor, uuid.UUID(request.ServiceAccountId), request.Body.Name, request.Body.Description)
	if err != nil {
		return nil, globalServiceAccountError(err, "update")
	}
	return api.UpdateGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) DeleteGlobalServiceAccount(ctx context.Context, request api.DeleteGlobalServiceAccountRequestObject) (api.DeleteGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if err := h.globalAccounts.Delete(ctx, actor, uuid.UUID(request.ServiceAccountId)); err != nil {
		return nil, globalServiceAccountError(err, "delete")
	}
	return api.DeleteGlobalServiceAccount204Response{}, nil
}

func (h apiHandler) EnableGlobalServiceAccount(ctx context.Context, request api.EnableGlobalServiceAccountRequestObject) (api.EnableGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	value, err := h.globalAccounts.SetStatus(ctx, actor, uuid.UUID(request.ServiceAccountId), true)
	if err != nil {
		return nil, globalServiceAccountError(err, "enable")
	}
	return api.EnableGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func (h apiHandler) DisableGlobalServiceAccount(ctx context.Context, request api.DisableGlobalServiceAccountRequestObject) (api.DisableGlobalServiceAccountResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	value, err := h.globalAccounts.SetStatus(ctx, actor, uuid.UUID(request.ServiceAccountId), false)
	if err != nil {
		return nil, globalServiceAccountError(err, "disable")
	}
	return api.DisableGlobalServiceAccount200JSONResponse(globalServiceAccountResponse(value)), nil
}

func globalServiceAccountResponse(value db.ServiceAccountRecord) api.GlobalServiceAccount {
	return api.GlobalServiceAccount{Id: openapi_types.UUID(value.ID), Name: value.Name, Description: value.Description, Status: api.GlobalServiceAccountStatus(value.Status), CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt, DisabledAt: value.DisabledAt}
}

func globalServiceAccountError(err error, operation string) error {
	statusChange := operation == "enable" || operation == "disable"
	invalid := errors.Is(err, serviceaccount.ErrInvalidGlobalServiceAccount)
	switch {
	case (operation == "update" || statusChange) && errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict):
		return problemError(409, "service_account_deleting", "This service account is being deleted")
	case isForbidden(err):
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	case operation == "list" && invalid:
		return problemError(400, "invalid_service_account_query", "The service-account query is invalid")
	case operation != "list" && operation != "create" && (!statusChange || !invalid) && errors.Is(err, db.ErrServiceAccountNotFound):
		return problemError(404, "service_account_not_found", "Service account not found")
	case invalid:
		return problemError(400, "invalid_service_account", "The service-account request is invalid")
	case (operation == "create" || operation == "update") && errors.Is(err, db.ErrServiceAccountConflict):
		return problemError(409, "service_account_exists", "A service account with that name already exists")
	}
	fallback := problemError(503, "service_account_service_unavailable", "The service-account service is temporarily unavailable")
	if operation == "list" || operation == "get" {
		return fallback
	}
	if operation == "delete" || operation == "disable" {
		if errors.Is(err, authz.ErrLastOwner) {
			return problemError(409, "last_owner", "The last environment owner cannot be removed")
		}
		if errors.Is(err, authz.ErrLastGlobalAdmin) {
			return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
		}
	}
	return preserveSessionError(err, fallback)
}
