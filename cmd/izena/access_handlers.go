package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/environment"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func principalFromGrant(kind api.PrincipalKind, id api.PrincipalId) (authz.Principal, error) {
	value := uuid.UUID(id)
	if value == uuid.Nil {
		return authz.Principal{}, access.ErrInvalid
	}
	switch authz.PrincipalKind(kind) {
	case authz.PrincipalUser:
		return authz.User(value.String()), nil
	case authz.PrincipalGroup:
		return authz.Group(value.String()), nil
	case authz.PrincipalServiceAccount:
		return authz.ServiceAccount(value.String()), nil
	default:
		return authz.Principal{}, access.ErrInvalid
	}
}

func (h apiHandler) ListEnvironmentGrants(ctx context.Context, request api.ListEnvironmentGrantsRequestObject) (api.ListEnvironmentGrantsResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	items, err := h.access.List(ctx, actor, uuid.UUID(request.EnvironmentId))
	if err != nil {
		return nil, listEnvironmentGrantsError(err)
	}
	result := make([]api.EnvironmentGrant, 0, len(items))
	for _, item := range items {
		result = append(result, grantResponse(item))
	}
	return api.ListEnvironmentGrants200JSONResponse(result), nil
}

func (h apiHandler) ListGrantableIdentities(ctx context.Context, request api.ListGrantableIdentitiesRequestObject) (api.ListGrantableIdentitiesResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	search, limit, offset := "", 0, 0
	var kind authz.PrincipalKind
	if request.Params.Search != nil {
		search = *request.Params.Search
	}
	if request.Params.PrincipalKind != nil {
		kind = authz.PrincipalKind(*request.Params.PrincipalKind)
	}
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.access.ListIdentities(ctx, actor, uuid.UUID(request.EnvironmentId), search, kind, limit, offset)
	if err != nil {
		return nil, listGrantableIdentitiesError(err)
	}
	items := make([]api.GrantableIdentity, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, api.GrantableIdentity{
			PrincipalKind: api.GrantableIdentityPrincipalKind(item.Principal.Kind),
			PrincipalId:   openapi_types.UUID(uuid.MustParse(item.Principal.ID)),
			Name:          item.Name,
			Email:         optionalPrincipalEmail(item.Email),
			Status:        api.GrantableIdentityStatusActive,
		})
	}
	return api.ListGrantableIdentities200JSONResponse(api.GrantableIdentityPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateEnvironmentGrant(ctx context.Context, request api.CreateEnvironmentGrantRequestObject) (api.CreateEnvironmentGrantResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	principal, err := principalFromGrant(api.PrincipalKind(request.Body.PrincipalKind), api.PrincipalId(request.Body.PrincipalId))
	if err != nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	zoneIDs := []authz.ZoneTarget(nil)
	if request.Body.ZoneTargets != nil {
		zoneIDs = zoneGrantTargets(*request.Body.ZoneTargets)
	}
	value, err := h.access.CreateScoped(ctx, actor, uuid.UUID(request.EnvironmentId), principal, authz.Relation(request.Body.Role), access.Scope(request.Body.Scope), zoneIDs)
	if err != nil {
		return nil, createEnvironmentGrantError(err)
	}
	return api.CreateEnvironmentGrant201JSONResponse(grantResponse(value)), nil
}

func (h apiHandler) UpdateEnvironmentGrant(ctx context.Context, request api.UpdateEnvironmentGrantRequestObject) (api.UpdateEnvironmentGrantResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	principal, err := principalFromGrant(request.PrincipalKind, request.PrincipalId)
	if err != nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	role := request.Role
	if request.Body.Role != nil {
		role = *request.Body.Role
	}
	zoneIDs := []authz.ZoneTarget(nil)
	if request.Body.ZoneTargets != nil {
		zoneIDs = zoneGrantTargets(*request.Body.ZoneTargets)
	}
	value, err := h.access.UpdateRoleScoped(ctx, actor, uuid.UUID(request.EnvironmentId), principal, authz.Relation(request.Role), authz.Relation(role), access.Scope(request.Body.Scope), zoneIDs)
	if err != nil {
		return nil, updateEnvironmentGrantError(err)
	}
	return api.UpdateEnvironmentGrant200JSONResponse(grantResponse(value)), nil
}

type deletedEnvironmentGrant struct {
	api.DeleteEnvironmentGrant204Response
	grant access.Grant
}

func (h apiHandler) DeleteEnvironmentGrant(ctx context.Context, request api.DeleteEnvironmentGrantRequestObject) (api.DeleteEnvironmentGrantResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	principal, err := principalFromGrant(request.PrincipalKind, request.PrincipalId)
	if err != nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	value, err := h.access.DeleteRole(ctx, actor, uuid.UUID(request.EnvironmentId), principal, authz.Relation(request.Role))
	if err != nil {
		return nil, deleteEnvironmentGrantError(err)
	}
	return deletedEnvironmentGrant{grant: value}, nil
}

func grantResponse(value access.Grant) api.EnvironmentGrant {
	targets := make([]api.ZoneGrantTarget, 0, len(value.ZoneTargets))
	for _, target := range value.ZoneTargets {
		targets = append(targets, api.ZoneGrantTarget{ServerId: uuid.MustParse(target.ServerID), ZoneId: target.ZoneID})
	}
	result := api.EnvironmentGrant{PrincipalId: openapi_types.UUID(uuid.MustParse(value.Principal.ID)), PrincipalKind: api.EnvironmentGrantPrincipalKind(value.Principal.Kind), Role: api.EnvironmentRole(value.Role), Scope: api.EnvironmentGrantScope(value.Scope), ZoneTargets: targets}
	if value.PrincipalName != "" {
		result.PrincipalName = &value.PrincipalName
	}
	result.PrincipalEmail = optionalPrincipalEmail(value.PrincipalEmail)
	return result
}

func zoneGrantTargets(values []api.ZoneGrantTarget) []authz.ZoneTarget {
	targets := make([]authz.ZoneTarget, 0, len(values))
	for _, value := range values {
		targets = append(targets, authz.ZoneTarget{ServerID: value.ServerId.String(), ZoneID: value.ZoneId})
	}
	return targets
}

func listEnvironmentGrantsError(err error) error {
	if errors.Is(err, access.ErrInvalid) || errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, authz.ErrInvalidResource) || errors.Is(err, authz.ErrInvalidRelation) {
		return problemError(400, "invalid_grant", "The environment grant is invalid")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to view environment access")
	}
	if errors.Is(err, environment.ErrEnvironmentNotFound) {
		return problemError(404, "environment_not_found", "Environment not found")
	}
	if errors.Is(err, access.ErrNotFound) {
		return problemError(404, "principal_not_found", "Grant principal not found")
	}
	return problemError(503, "access_service_unavailable", "The access service is temporarily unavailable")
}

func listGrantableIdentitiesError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage environment access")
	}
	if errors.Is(err, access.ErrInvalid) {
		return problemError(400, "invalid_identity_query", "The identity query is invalid")
	}
	if errors.Is(err, environment.ErrEnvironmentNotFound) {
		return problemError(404, "environment_not_found", "Environment not found")
	}
	return problemError(503, "access_service_unavailable", "The access service is temporarily unavailable")
}

func createEnvironmentGrantError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage environment access")
	}
	if errors.Is(err, access.ErrConflict) {
		return problemError(409, "grant_exists", "That principal already has that role")
	}
	if errors.Is(err, access.ErrDisabled) {
		return problemError(409, "disabled_principal", "A disabled identity cannot receive an environment grant")
	}
	if errors.Is(err, access.ErrInvalid) || errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, authz.ErrInvalidResource) || errors.Is(err, authz.ErrInvalidRelation) {
		return problemError(400, "invalid_grant", "The grant request is invalid")
	}
	if errors.Is(err, environment.ErrEnvironmentNotFound) {
		return problemError(404, "environment_not_found", "Environment not found")
	}
	if errors.Is(err, access.ErrNotFound) {
		return problemError(404, "principal_not_found", "Grant principal not found")
	}
	return preserveSessionError(err, problemError(503, "access_service_unavailable", "The access service is temporarily unavailable"))
}

func updateEnvironmentGrantError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage environment access")
	}
	if errors.Is(err, environment.ErrEnvironmentNotFound) {
		return problemError(404, "environment_not_found", "Environment not found")
	}
	if errors.Is(err, access.ErrNotFound) {
		return problemError(404, "grant_not_found", "Grant not found")
	}
	if errors.Is(err, access.ErrConflict) {
		return problemError(409, "grant_exists", "That principal already has that role")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The environment must retain an owner")
	}
	if errors.Is(err, access.ErrDisabled) {
		return problemError(409, "disabled_principal", "A disabled identity cannot receive an environment grant")
	}
	if errors.Is(err, access.ErrInvalid) || errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, authz.ErrInvalidResource) || errors.Is(err, authz.ErrInvalidRelation) {
		return problemError(400, "invalid_grant", "The grant request is invalid")
	}
	return preserveSessionError(err, problemError(503, "access_service_unavailable", "The access service is temporarily unavailable"))
}

func deleteEnvironmentGrantError(err error) error {
	if errors.Is(err, access.ErrInvalid) || errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, authz.ErrInvalidResource) || errors.Is(err, authz.ErrInvalidRelation) {
		return problemError(400, "invalid_grant", "The environment grant is invalid")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage environment access")
	}
	if errors.Is(err, environment.ErrEnvironmentNotFound) {
		return problemError(404, "environment_not_found", "Environment not found")
	}
	if errors.Is(err, access.ErrNotFound) {
		return problemError(404, "grant_not_found", "Grant not found")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The environment must retain an owner")
	}
	return preserveSessionError(err, problemError(503, "access_service_unavailable", "The access service is temporarily unavailable"))
}

func optionalPrincipalEmail(value string) *openapi_types.Email {
	if value == "" {
		return nil
	}
	email := openapi_types.Email(value)
	return &email
}
