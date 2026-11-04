package main

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/db"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func (h apiHandler) ListPersonalTokens(ctx context.Context, _ api.ListPersonalTokensRequestObject) (api.ListPersonalTokensResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	values, err := h.personalTokens.List(ctx, actor)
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
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	if request.Body == nil {
		return nil, serviceaccount.ErrInvalidAPIToken
	}
	grants := personalTokenGrants(request.Body.Grants)
	value, err := h.personalTokens.Create(ctx, actor, request.Body.Name, grants)
	if err != nil {
		return nil, personalTokenError(err)
	}
	metadata, err := personalTokenResponse(value.PersonalToken)
	if err != nil {
		return nil, err
	}
	token, secret := string(value.Credential.AccessToken.Bytes()), string(value.Credential.ClientSecret.Bytes())
	return api.CreatePersonalToken201JSONResponse{
		Id: metadata.Id, UserId: metadata.UserId, Name: metadata.Name, CreatedAt: metadata.CreatedAt, Grants: metadata.Grants,
		Token: &token, ClientId: value.Credential.ClientID, ClientSecret: &secret, TokenEndpoint: value.Credential.TokenEndpoint,
	}, nil
}

func (h apiHandler) DeletePersonalToken(ctx context.Context, request api.DeletePersonalTokenRequestObject) (api.DeletePersonalTokenResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	if err := h.personalTokens.Delete(ctx, actor, request.TokenId); err != nil {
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
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return api.PersonalToken{}, httpserver.ErrAuthenticationRequired
	}
	value, err := h.personalTokens.SetStatus(ctx, actor, id, enabled)
	if err != nil {
		return api.PersonalToken{}, personalTokenError(err)
	}
	return personalTokenResponse(value)
}

func (h apiHandler) ReplacePersonalTokenGrants(ctx context.Context, request api.ReplacePersonalTokenGrantsRequestObject) (api.ReplacePersonalTokenGrantsResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	if request.Body == nil {
		return nil, serviceaccount.ErrInvalidAPIToken
	}
	grants := personalTokenGrants(request.Body.Grants)
	value, err := h.personalTokens.ReplaceGrants(ctx, actor, request.TokenId, grants)
	if err != nil {
		return nil, personalTokenError(err)
	}
	metadata, err := personalTokenResponse(value)
	if err != nil {
		return nil, err
	}
	return api.ReplacePersonalTokenGrants200JSONResponse(metadata), nil
}

func personalTokenGrants(values []api.PersonalTokenGrant) []authz.CredentialGrant {
	grants := make([]authz.CredentialGrant, 0, len(values))
	for _, grant := range values {
		value := authz.CredentialGrant{EnvironmentID: grant.EnvironmentId.String(), Role: authz.Relation(grant.Role)}
		if grant.ServerId != nil {
			value.ServerID = grant.ServerId.String()
		}
		if grant.ZoneId != nil {
			value.ZoneID = *grant.ZoneId
		}
		grants = append(grants, value)
	}
	return grants
}

func personalTokenResponse(value serviceaccount.PersonalToken) (api.PersonalToken, error) {
	grants := make([]api.PersonalTokenGrant, 0, len(value.Grants))
	for _, grant := range value.Grants {
		environment, err := uuid.Parse(grant.EnvironmentID)
		if err != nil {
			return api.PersonalToken{}, httpserver.ErrOperationUnavailable
		}
		item := api.PersonalTokenGrant{EnvironmentId: environment, Role: api.PersonalTokenGrantRole(grant.Role)}
		if grant.ServerID != "" {
			server, err := uuid.Parse(grant.ServerID)
			if err != nil {
				return api.PersonalToken{}, httpserver.ErrOperationUnavailable
			}
			item.ServerId = &server
			if grant.ZoneID != "" {
				item.ZoneId = &grant.ZoneID
			}
		}
		grants = append(grants, item)
	}
	return api.PersonalToken{Id: value.Record.ID, UserId: value.Record.UserID, Name: value.Record.Name,
		CreatedAt: value.Record.CreatedAt, Status: api.APITokenStatus(value.Record.Status), DisabledAt: value.Record.DisabledAt, Grants: grants}, nil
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
