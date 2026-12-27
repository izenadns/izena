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
)

func (h apiHandler) ListPersonalTokens(ctx context.Context, _ api.ListPersonalTokensRequestObject) (api.ListPersonalTokensResponseObject, error) {
	values, err := h.personalTokens.List(ctx)
	if err != nil {
		return nil, personalTokenError(err)
	}
	items := make(api.ListPersonalTokens200JSONResponse, 0, len(values))
	for _, value := range values {
		item, err := personalTokenResponse(value)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (h apiHandler) CreatePersonalToken(ctx context.Context, request api.CreatePersonalTokenRequestObject) (api.CreatePersonalTokenResponseObject, error) {
	if request.Body == nil {
		return nil, serviceaccount.ErrInvalidAPIToken
	}
	value, err := h.personalTokens.Create(ctx, request.Body.Name, personalTokenGrants(request.Body.Grants))
	if err != nil {
		return nil, personalTokenError(err)
	}
	token, secret := string(value.Credential.AccessToken.Bytes()), string(value.Credential.ClientSecret.Bytes())
	return api.CreatePersonalToken201JSONResponse{
		Id: value.Metadata.ID, UserId: value.Metadata.UserID, Name: value.Metadata.Name, CreatedAt: value.Metadata.CreatedAt,
		Grants: append([]api.PersonalTokenGrant{}, request.Body.Grants...),
		Token:  &token, ClientId: value.Credential.ClientID, ClientSecret: &secret, TokenEndpoint: value.Credential.TokenEndpoint,
	}, nil
}

func (h apiHandler) DeletePersonalToken(ctx context.Context, request api.DeletePersonalTokenRequestObject) (api.DeletePersonalTokenResponseObject, error) {
	if err := h.personalTokens.Delete(ctx, request.TokenId); err != nil {
		return nil, personalTokenError(err)
	}
	return api.DeletePersonalToken204Response{}, nil
}

func (h apiHandler) DisablePersonalToken(ctx context.Context, request api.DisablePersonalTokenRequestObject) (api.DisablePersonalTokenResponseObject, error) {
	value, err := h.setPersonalTokenStatus(ctx, request.TokenId, false)
	if err != nil {
		return nil, err
	}
	return api.DisablePersonalToken200JSONResponse(value), nil
}

func (h apiHandler) EnablePersonalToken(ctx context.Context, request api.EnablePersonalTokenRequestObject) (api.EnablePersonalTokenResponseObject, error) {
	value, err := h.setPersonalTokenStatus(ctx, request.TokenId, true)
	if err != nil {
		return nil, err
	}
	return api.EnablePersonalToken200JSONResponse(value), nil
}

func (h apiHandler) setPersonalTokenStatus(ctx context.Context, id uuid.UUID, enabled bool) (api.PersonalToken, error) {
	value, err := h.personalTokens.SetStatus(ctx, id, enabled)
	if err != nil {
		return api.PersonalToken{}, personalTokenError(err)
	}
	return personalTokenResponse(value)
}

func (h apiHandler) ReplacePersonalTokenGrants(ctx context.Context, request api.ReplacePersonalTokenGrantsRequestObject) (api.ReplacePersonalTokenGrantsResponseObject, error) {
	if request.Body == nil {
		return nil, serviceaccount.ErrInvalidAPIToken
	}
	grants := personalTokenGrants(request.Body.Grants)
	value, err := h.personalTokens.ReplaceGrants(ctx, request.TokenId, grants)
	if err != nil {
		return nil, personalTokenError(err)
	}
	metadata, err := personalTokenResponse(value)
	if err != nil {
		return nil, err
	}
	return api.ReplacePersonalTokenGrants200JSONResponse(metadata), nil
}

func personalTokenGrants(values []api.PersonalTokenGrant) []db.CredentialGrant {
	grants := make([]db.CredentialGrant, len(values))
	for i, grant := range values {
		grants[i] = db.CredentialGrant{EnvironmentID: grant.EnvironmentId, ItemID: grant.ItemId, Role: string(grant.Role)}
		if grant.Parent != nil {
			grants[i].Parent = &db.ParentRef{ID: grant.Parent.Id, Kind: grant.Parent.Kind}
		}
	}
	return grants
}

func personalTokenResponse(record db.APITokenRecord) (api.PersonalToken, error) {
	if record.Grants == nil {
		return api.PersonalToken{}, httpserver.ErrOperationUnavailable
	}
	grants := make([]api.PersonalTokenGrant, len(record.Grants))
	for i, grant := range record.Grants {
		if grant.EnvironmentID == uuid.Nil || grant.Parent != nil && !grant.Parent.Valid() || grant.ItemID != nil && (grant.Parent == nil || !authz.ValidItemID(*grant.ItemID)) {
			return api.PersonalToken{}, httpserver.ErrOperationUnavailable
		}
		grants[i] = api.PersonalTokenGrant{EnvironmentId: grant.EnvironmentID, Parent: parentResponse(grant.Parent), ItemId: grant.ItemID, Role: api.PersonalTokenGrantRole(grant.Role)}
	}
	return api.PersonalToken{Id: record.ID, UserId: record.UserID, Name: record.Name,
		CreatedAt: record.CreatedAt, Status: api.APITokenStatus(record.Status), DisabledAt: record.DisabledAt, Grants: grants}, nil
}

func personalTokenError(err error) error {
	if errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
		return tokenLifecycleConflict()
	}
	if errors.Is(err, authz.ErrInvalidResource) {
		return serviceaccount.ErrInvalidAPIToken
	}
	for _, known := range []error{authz.ErrForbidden, db.ErrAPITokenNotFound, serviceaccount.ErrInvalidAPIToken} {
		if errors.Is(err, known) {
			return known
		}
	}
	return preserveSessionError(err, httpserver.ErrOperationUnavailable)
}
