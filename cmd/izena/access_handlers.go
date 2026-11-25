package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/environment"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func principalFromGrant(kind api.PrincipalKind, id api.PrincipalId) (authz.Principal, error) {
	if id == uuid.Nil || !kind.Valid() {
		return authz.Principal{}, access.ErrInvalid
	}
	return authz.Principal{Kind: authz.PrincipalKind(kind), ID: id}, nil
}

func (h apiHandler) ListEnvironmentGrants(ctx context.Context, request api.ListEnvironmentGrantsRequestObject) (api.ListEnvironmentGrantsResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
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
	actor, _ := requestPrincipal(ctx)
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
			PrincipalKind: api.GrantableIdentityPrincipalKind(item.Kind),
			PrincipalId:   item.ID,
			Name:          item.Name,
			Email:         optionalStringPointer(openapi_types.Email(item.Email)),
			Status:        api.GrantableIdentityStatusActive,
		})
	}
	return api.ListGrantableIdentities200JSONResponse(api.GrantableIdentityPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateEnvironmentGrant(ctx context.Context, request api.CreateEnvironmentGrantRequestObject) (api.CreateEnvironmentGrantResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	principal, err := principalFromGrant(api.PrincipalKind(request.Body.PrincipalKind), api.PrincipalId(request.Body.PrincipalId))
	if err != nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	value, err := h.access.ChangeGrant(ctx, actor, uuid.UUID(request.EnvironmentId), principal, nil,
		new(authz.Relation(request.Body.Role)), access.Scope(request.Body.Scope), zoneGrantTargets(request.Body.ZoneTargets))
	if err != nil {
		return nil, environmentGrantMutationError(err, http.MethodPost)
	}
	return api.CreateEnvironmentGrant201JSONResponse(grantResponse(value)), nil
}

func (h apiHandler) UpdateEnvironmentGrant(ctx context.Context, request api.UpdateEnvironmentGrantRequestObject) (api.UpdateEnvironmentGrantResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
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
	value, err := h.access.ChangeGrant(ctx, actor, uuid.UUID(request.EnvironmentId), principal, new(authz.Relation(request.Role)),
		new(authz.Relation(role)), access.Scope(request.Body.Scope), zoneGrantTargets(request.Body.ZoneTargets))
	if err != nil {
		return nil, environmentGrantMutationError(err, http.MethodPatch)
	}
	return api.UpdateEnvironmentGrant200JSONResponse(grantResponse(value)), nil
}

type deletedEnvironmentGrant struct {
	api.DeleteEnvironmentGrant204Response
	grant access.Grant
}

func (h apiHandler) DeleteEnvironmentGrant(ctx context.Context, request api.DeleteEnvironmentGrantRequestObject) (api.DeleteEnvironmentGrantResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	principal, err := principalFromGrant(request.PrincipalKind, request.PrincipalId)
	if err != nil {
		return nil, problemError(400, "invalid_grant", "The grant request is invalid")
	}
	value, err := h.access.ChangeGrant(ctx, actor, uuid.UUID(request.EnvironmentId), principal, new(authz.Relation(request.Role)), nil, "", nil)
	if err != nil {
		return nil, environmentGrantMutationError(err, http.MethodDelete)
	}
	return deletedEnvironmentGrant{grant: value}, nil
}

func grantResponse(value access.Grant) api.EnvironmentGrant {
	targets := make([]api.ZoneGrantTarget, 0, len(value.ZoneTargets))
	for _, target := range value.ZoneTargets {
		targets = append(targets, api.ZoneGrantTarget{ServerId: target.ServerID, ZoneId: target.ZoneID})
	}
	return api.EnvironmentGrant{
		PrincipalId: value.Principal.ID, PrincipalKind: api.EnvironmentGrantPrincipalKind(value.Principal.Kind),
		PrincipalName: optionalStringPointer(value.PrincipalName), PrincipalEmail: optionalStringPointer(openapi_types.Email(value.PrincipalEmail)),
		Role: api.EnvironmentRole(value.Role), Scope: api.EnvironmentGrantScope(value.Scope), ZoneTargets: targets,
	}
}

func zoneGrantTargets(values *[]api.ZoneGrantTarget) []authz.ZoneTarget {
	if values == nil {
		return nil
	}
	targets := make([]authz.ZoneTarget, 0, len(*values))
	for _, value := range *values {
		targets = append(targets, authz.ZoneTarget{ServerID: value.ServerId, ZoneID: value.ZoneId})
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

func environmentGrantMutationError(err error, method string) error {
	invalid := errors.Is(err, access.ErrInvalid) || errors.Is(err, authz.ErrInvalidPrincipal) || errors.Is(err, authz.ErrInvalidResource) || errors.Is(err, authz.ErrInvalidRelation)
	if method == http.MethodDelete && invalid {
		return problemError(400, "invalid_grant", "The environment grant is invalid")
	}
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage environment access")
	}
	if method != http.MethodPost {
		switch {
		case errors.Is(err, environment.ErrEnvironmentNotFound):
			return problemError(404, "environment_not_found", "Environment not found")
		case errors.Is(err, access.ErrNotFound):
			return problemError(404, "grant_not_found", "Grant not found")
		}
	}
	switch {
	case method != http.MethodDelete && errors.Is(err, access.ErrConflict):
		return problemError(409, "grant_exists", "That principal already has that role")
	case method != http.MethodDelete && errors.Is(err, access.ErrZoneTargetsChanged):
		return problemError(409, "zone_targets_changed", "The selected zones could not be confirmed. Refresh and try again")
	case method != http.MethodPost && errors.Is(err, authz.ErrLastOwner):
		return problemError(409, "last_owner", "The environment must retain an owner")
	case method != http.MethodDelete && errors.Is(err, access.ErrDisabled):
		return problemError(409, "disabled_principal", "A disabled identity cannot receive an environment grant")
	case invalid:
		return problemError(400, "invalid_grant", "The grant request is invalid")
	case errors.Is(err, environment.ErrEnvironmentNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, access.ErrNotFound):
		return problemError(404, "principal_not_found", "Grant principal not found")
	default:
		return preserveSessionError(err, problemError(503, "access_service_unavailable", "The access service is temporarily unavailable"))
	}
}
