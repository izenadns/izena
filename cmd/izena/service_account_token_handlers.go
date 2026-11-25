package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/serviceaccount"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func apiTokenResponse(value db.APITokenRecord) api.APIToken {
	if value.DisabledAt != nil {
		disabledAt := value.DisabledAt.UTC()
		value.DisabledAt = &disabledAt
	}
	return api.APIToken{
		Id: openapi_types.UUID(value.ID), ServiceAccountId: openapi_types.UUID(value.ServiceAccountID), Name: value.Name,
		CreatedAt: value.CreatedAt, Status: api.APITokenStatus(value.Status), DisabledAt: value.DisabledAt,
	}
}

func apiTokenCreationResponse(value serviceaccount.APITokenCreation) api.APITokenCreation {
	token, secret := string(value.Credential.AccessToken.Bytes()), string(value.Credential.ClientSecret.Bytes())
	return api.APITokenCreation{
		Id: openapi_types.UUID(value.Metadata.ID), ServiceAccountId: openapi_types.UUID(value.Metadata.ServiceAccountID), Name: value.Metadata.Name,
		CreatedAt: value.Metadata.CreatedAt, Token: &token,
		ClientId: value.Credential.ClientID, ClientSecret: &secret, TokenEndpoint: value.Credential.TokenEndpoint,
	}
}

func (h apiHandler) ListGlobalServiceAccountTokens(ctx context.Context, request api.ListGlobalServiceAccountTokensRequestObject) (api.ListGlobalServiceAccountTokensResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	values, err := h.globalAccounts.ListTokens(ctx, actor, uuid.UUID(request.ServiceAccountId))
	if err != nil {
		return nil, globalTokenError(err, "list")
	}
	items := make([]api.APIToken, 0, len(values))
	for _, value := range values {
		items = append(items, apiTokenResponse(value))
	}
	return api.ListGlobalServiceAccountTokens200JSONResponse(items), nil
}

func (h apiHandler) CreateGlobalServiceAccountToken(ctx context.Context, request api.CreateGlobalServiceAccountTokenRequestObject) (api.CreateGlobalServiceAccountTokenResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_api_token", "The token request is invalid")
	}
	value, err := h.globalAccounts.CreateToken(ctx, actor, uuid.UUID(request.ServiceAccountId), request.Body.Name)
	if err != nil {
		return nil, globalTokenError(err, "create")
	}
	return api.CreateGlobalServiceAccountToken201JSONResponse(apiTokenCreationResponse(value)), nil
}

func (h apiHandler) DeleteGlobalServiceAccountToken(ctx context.Context, request api.DeleteGlobalServiceAccountTokenRequestObject) (api.DeleteGlobalServiceAccountTokenResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if err := h.globalAccounts.DeleteToken(ctx, actor, uuid.UUID(request.ServiceAccountId), uuid.UUID(request.TokenId)); err != nil {
		return nil, globalTokenError(err, "change")
	}
	return api.DeleteGlobalServiceAccountToken204Response{}, nil
}

func (h apiHandler) DisableGlobalServiceAccountToken(ctx context.Context, request api.DisableGlobalServiceAccountTokenRequestObject) (api.DisableGlobalServiceAccountTokenResponseObject, error) {
	value, err := h.setGlobalServiceAccountTokenStatus(ctx, request.ServiceAccountId, request.TokenId, false)
	if err != nil {
		return nil, globalTokenError(err, "change")
	}
	return api.DisableGlobalServiceAccountToken200JSONResponse(value), nil
}

func (h apiHandler) EnableGlobalServiceAccountToken(ctx context.Context, request api.EnableGlobalServiceAccountTokenRequestObject) (api.EnableGlobalServiceAccountTokenResponseObject, error) {
	value, err := h.setGlobalServiceAccountTokenStatus(ctx, request.ServiceAccountId, request.TokenId, true)
	if err != nil {
		return nil, globalTokenError(err, "change")
	}
	return api.EnableGlobalServiceAccountToken200JSONResponse(value), nil
}

func (h apiHandler) setGlobalServiceAccountTokenStatus(ctx context.Context, serviceAccountID, tokenID openapi_types.UUID, enabled bool) (api.APIToken, error) {
	actor, _ := requestPrincipal(ctx)
	value, err := h.globalAccounts.SetTokenStatus(ctx, actor, uuid.UUID(serviceAccountID), uuid.UUID(tokenID), enabled)
	if err != nil {
		return api.APIToken{}, err
	}
	return apiTokenResponse(value), nil
}

func tokenLifecycleConflict() error {
	return problemError(409, "token_lifecycle_conflict", "This token can only be deleted")
}

func globalTokenError(err error, operation string) error {
	switch {
	case operation == "change" && errors.Is(err, serviceaccount.ErrTokenLifecycleConflict):
		return tokenLifecycleConflict()
	case operation == "change" && errors.Is(err, httpserver.ErrAuthenticationRequired):
		return problemError(401, "authentication_required", "Authentication required")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	case operation == "create" && errors.Is(err, serviceaccount.ErrInvalidAPIToken):
		return problemError(400, "invalid_api_token", "The token request is invalid")
	case operation == "create" && errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict):
		return problemError(409, "token_conflict", "The service account cannot issue this token")
	case operation != "change" && errors.Is(err, db.ErrServiceAccountNotFound):
		return problemError(404, "service_account_not_found", "Service account not found")
	case operation == "change" && errors.Is(err, db.ErrAPITokenNotFound):
		return problemError(404, "token_not_found", "Token not found")
	case operation == "change" && errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict):
		return problemError(409, "service_account_disabled", "Enable the service account before enabling its token")
	case operation == "change" && errors.Is(err, authz.ErrLastGlobalAdmin):
		return problemError(409, "last_global_admin", "The last usable global administrator credential cannot be removed")
	case operation == "change" && errors.Is(err, authz.ErrLastOwner):
		return problemError(409, "last_owner", "The last usable environment owner credential cannot be removed")
	}
	if operation == "list" {
		return operationFallbackError(err, "token_service_unavailable", "Token service is temporarily unavailable")
	}
	return preserveSessionError(err, problemError(503, "token_service_unavailable", "Token service is temporarily unavailable"))
}
