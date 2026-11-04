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

func apiTokenResponse(value serviceaccount.APIToken) api.APIToken {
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
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	values, err := h.globalTokens.List(ctx, actor, uuid.UUID(request.ServiceAccountId))
	if err != nil {
		return nil, globalTokenListError(err)
	}
	items := make([]api.APIToken, 0, len(values))
	for _, value := range values {
		items = append(items, apiTokenResponse(value))
	}
	return api.ListGlobalServiceAccountTokens200JSONResponse(items), nil
}

func (h apiHandler) CreateGlobalServiceAccountToken(ctx context.Context, request api.CreateGlobalServiceAccountTokenRequestObject) (api.CreateGlobalServiceAccountTokenResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_api_token", "The token request is invalid")
	}
	value, err := h.globalTokens.Create(ctx, actor, uuid.UUID(request.ServiceAccountId), request.Body.Name)
	if err != nil {
		return nil, globalTokenCreateError(err)
	}
	return api.CreateGlobalServiceAccountToken201JSONResponse(apiTokenCreationResponse(value)), nil
}

func (h apiHandler) DeleteGlobalServiceAccountToken(ctx context.Context, request api.DeleteGlobalServiceAccountTokenRequestObject) (api.DeleteGlobalServiceAccountTokenResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.globalTokens.Delete(ctx, actor, uuid.UUID(request.ServiceAccountId), uuid.UUID(request.TokenId)); err != nil {
		return nil, globalTokenLifecycleError(err)
	}
	return api.DeleteGlobalServiceAccountToken204Response{}, nil
}

func (h apiHandler) DisableGlobalServiceAccountToken(ctx context.Context, request api.DisableGlobalServiceAccountTokenRequestObject) (api.DisableGlobalServiceAccountTokenResponseObject, error) {
	value, err := h.setGlobalServiceAccountTokenStatus(ctx, request.ServiceAccountId, request.TokenId, false)
	if err != nil {
		return nil, globalTokenLifecycleError(err)
	}
	return api.DisableGlobalServiceAccountToken200JSONResponse(value), nil
}

func (h apiHandler) EnableGlobalServiceAccountToken(ctx context.Context, request api.EnableGlobalServiceAccountTokenRequestObject) (api.EnableGlobalServiceAccountTokenResponseObject, error) {
	value, err := h.setGlobalServiceAccountTokenStatus(ctx, request.ServiceAccountId, request.TokenId, true)
	if err != nil {
		return nil, globalTokenLifecycleError(err)
	}
	return api.EnableGlobalServiceAccountToken200JSONResponse(value), nil
}

func (h apiHandler) setGlobalServiceAccountTokenStatus(ctx context.Context, serviceAccountID, tokenID openapi_types.UUID, enabled bool) (api.APIToken, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return api.APIToken{}, httpserver.ErrAuthenticationRequired
	}
	value, err := h.globalTokens.SetStatus(ctx, actor, uuid.UUID(serviceAccountID), uuid.UUID(tokenID), enabled)
	if err != nil {
		return api.APIToken{}, err
	}
	return apiTokenResponse(value), nil
}

func globalTokenListError(err error) error {
	if errors.Is(err, authz.ErrForbidden) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	return operationFallbackError(err, "token_service_unavailable", "Token service is temporarily unavailable")
}

func globalTokenCreateError(err error) error {
	if errors.Is(err, authz.ErrForbidden) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, serviceaccount.ErrInvalidAPIToken) {
		return problemError(400, "invalid_api_token", "The token request is invalid")
	}
	if errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
		return problemError(409, "token_conflict", "The service account cannot issue this token")
	}
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return problemError(404, "service_account_not_found", "Service account not found")
	}
	return preserveSessionError(err, problemError(503, "token_service_unavailable", "Token service is temporarily unavailable"))
}

func tokenLifecycleConflict() error {
	return problemError(409, "token_lifecycle_conflict", "This token can only be deleted")
}

func globalTokenLifecycleError(err error) error {
	if errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
		return tokenLifecycleConflict()
	}
	if errors.Is(err, httpserver.ErrAuthenticationRequired) {
		return problemError(401, "authentication_required", "Authentication required")
	}
	if errors.Is(err, authz.ErrForbidden) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, db.ErrAPITokenNotFound) {
		return problemError(404, "token_not_found", "Token not found")
	}
	if errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
		return problemError(409, "service_account_disabled", "Enable the service account before enabling its token")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last usable global administrator credential cannot be removed")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The last usable environment owner credential cannot be removed")
	}
	return preserveSessionError(err, problemError(503, "token_service_unavailable", "Token service is temporarily unavailable"))
}
